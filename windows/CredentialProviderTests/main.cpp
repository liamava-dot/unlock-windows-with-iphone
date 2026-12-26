// Created by Rui MA on 27 Sep 2026
// Modified by Liam on 27 Oct 2026

#include "UnlockCredentialProvider.h"
#include "../CredentialProvider/CredentialSerialization.h"
#include "../CredentialProvider/ApprovalPolling.h"
#include "../SavedCredential/SavedCredentialIpc.h"
#include "../SavedCredential/AutomaticUnlock.h"
#include "../SavedCredential/CredentialWake.h"
#include "../ComponentFiles.h"
#include "../Resources/resource.h"

#include <Windows.h>
#include <initguid.h>
#include <propkey.h>
#include <ShlGuid.h>
#include <wincred.h>
#define SECURITY_WIN32
#include <sspi.h>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <stdexcept>
#include <string>
#include <vector>
#include <initializer_list>

namespace {

using unlock_windows::credential_provider::kUnlockCredentialProviderClsid;

using GetClassObject = HRESULT(STDAPICALLTYPE*)(REFCLSID, REFIID, LPVOID*);
using CanUnloadNow = HRESULT(STDAPICALLTYPE*)();

class TestEvents final : public ICredentialProviderEvents {
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** value) override {
        if (value == nullptr) return E_POINTER;
        *value = nullptr;
        if (!IsEqualIID(iid, IID_IUnknown) && !IsEqualIID(iid, __uuidof(ICredentialProviderEvents))) {
            return E_NOINTERFACE;
        }
        *value = static_cast<ICredentialProviderEvents*>(this);
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++references; }
    ULONG STDMETHODCALLTYPE Release() override { return --references; }
    HRESULT STDMETHODCALLTYPE CredentialsChanged(UINT_PTR) override {
        ++changes;
        return S_OK;
    }
    std::atomic<ULONG> references{1};
    unsigned int changes = 0;
};

void require(const bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

class TestUser final : public ICredentialProviderUser {
public:
    explicit TestUser(const wchar_t* sid) : sid_(sid) {}

    HRESULT STDMETHODCALLTYPE QueryInterface(
        REFIID riid,
        void** object
    ) override {
        if (object == nullptr) {
            return E_POINTER;
        }
        *object = nullptr;
        if (IsEqualIID(riid, IID_IUnknown) ||
            IsEqualIID(riid, __uuidof(ICredentialProviderUser))) {
            *object = static_cast<ICredentialProviderUser*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return refCount_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        return refCount_.fetch_sub(1, std::memory_order_acq_rel) - 1;
    }

    HRESULT STDMETHODCALLTYPE GetSid(LPWSTR* sid) override {
        if (sid == nullptr) {
            return E_POINTER;
        }
        *sid = nullptr;
        const auto bytes = (sid_.size() + 1) * sizeof(wchar_t);
        *sid = static_cast<LPWSTR>(CoTaskMemAlloc(bytes));
        if (*sid == nullptr) {
            return E_OUTOFMEMORY;
        }
        std::memcpy(*sid, sid_.c_str(), bytes);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetProviderID(GUID* providerId) override {
        if (providerId == nullptr) {
            return E_POINTER;
        }
        *providerId = GUID{};
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetStringValue(
        REFPROPERTYKEY key,
        LPWSTR* stringValue
    ) override {
        if (stringValue == nullptr) {
            return E_POINTER;
        }
        *stringValue = nullptr;
        const wchar_t* value = nullptr;
        if (IsEqualPropertyKey(key, PKEY_Identity_PrimarySid)) {
            value = sid_.c_str();
        } else if (IsEqualPropertyKey(key, PKEY_Identity_QualifiedUserName)) {
            value = L"MicrosoftAccount\\test@example.com";
        } else if (IsEqualPropertyKey(key, PKEY_Identity_UserName)) {
            value = L"test@example.com";
        } else {
            return E_NOTIMPL;
        }
        const auto bytes = (std::wcslen(value) + 1) * sizeof(wchar_t);
        *stringValue = static_cast<LPWSTR>(CoTaskMemAlloc(bytes));
        if (*stringValue == nullptr) {
            return E_OUTOFMEMORY;
        }
        std::memcpy(*stringValue, value, bytes);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetValue(
        REFPROPERTYKEY,
        PROPVARIANT* value
    ) override {
        if (value != nullptr) {
            *value = {};
        }
        return E_NOTIMPL;
    }

private:
    std::atomic<ULONG> refCount_{1};
    std::wstring sid_;
};

class TestUserArray final : public ICredentialProviderUserArray {
public:
    explicit TestUserArray(const wchar_t* sid) : user_(sid) {}

    HRESULT STDMETHODCALLTYPE QueryInterface(
        REFIID riid,
        void** object
    ) override {
        if (object == nullptr) {
            return E_POINTER;
        }
        *object = nullptr;
        if (IsEqualIID(riid, IID_IUnknown) ||
            IsEqualIID(riid, __uuidof(ICredentialProviderUserArray))) {
            *object = static_cast<ICredentialProviderUserArray*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return refCount_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        return refCount_.fetch_sub(1, std::memory_order_acq_rel) - 1;
    }

    HRESULT STDMETHODCALLTYPE SetProviderFilter(REFGUID) override {
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetAccountOptions(
        CREDENTIAL_PROVIDER_ACCOUNT_OPTIONS* options
    ) override {
        if (options == nullptr) {
            return E_POINTER;
        }
        *options = CPAO_NONE;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetCount(DWORD* count) override {
        if (count == nullptr) {
            return E_POINTER;
        }
        *count = 1;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetAt(
        DWORD index,
        ICredentialProviderUser** user
    ) override {
        if (user == nullptr) {
            return E_POINTER;
        }
        *user = nullptr;
        if (index != 0) {
            return E_INVALIDARG;
        }
        *user = &user_;
        user_.AddRef();
        return S_OK;
    }

private:
    std::atomic<ULONG> refCount_{1};
    TestUser user_;
};

std::wstring moduleDirectory() {
    std::wstring path(32'768, L'\0');
    const DWORD length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    require(length != 0 && length < path.size(), "GetModuleFileNameW failed");
    path.resize(length);
    const auto separator = path.find_last_of(L'\\');
    require(separator != std::wstring::npos, "test executable path has no directory");
    path.resize(separator + 1);
    return path;
}

struct Serialization final {
    BYTE* value = nullptr;
    DWORD bytes = 0;
    ~Serialization() {
        if (value) {
            SecureZeroMemory(value, bytes);
            CoTaskMemFree(value);
        }
    }
};

std::wstring packedString(const Serialization& serialized, const UNICODE_STRING& field, std::size_t& offset) {
    require(reinterpret_cast<ULONG_PTR>(field.Buffer) == offset && field.Length == field.MaximumLength &&
        field.Length % sizeof(wchar_t) == 0 && offset <= serialized.bytes && field.Length <= serialized.bytes - offset,
        "native strings must be consecutive byte offsets within the serialization buffer");
    const std::wstring result(reinterpret_cast<const wchar_t*>(serialized.value + offset), field.Length / sizeof(wchar_t));
    offset += field.Length;
    return result;
}

void testPasswordSerialization() {
    using unlock_windows::credential_provider::serializePassword;
    using unlock_windows::saved_credential::localAccountIdentity;
    const auto identity = localAccountIdentity(L"S-1-5-21-1-2-3-1001", L"TEST-PC", L"élise 用户");
    wchar_t password[] = L"Test-only password! 123";
    for (const auto scenario : {CPUS_LOGON, CPUS_UNLOCK_WORKSTATION}) {
        Serialization serialized;
        require(serializePassword(identity.qualifiedUserName, identity.providerId, password, scenario,
            &serialized.value, &serialized.bytes) == S_OK && serialized.bytes >= sizeof(KERB_INTERACTIVE_UNLOCK_LOGON),
            "local password must serialize for either Windows logon/unlock scenario");
        const auto* native = reinterpret_cast<const KERB_INTERACTIVE_UNLOCK_LOGON*>(serialized.value);
        require(native->Logon.MessageType == (scenario == CPUS_LOGON ? KerbInteractiveLogon : KerbWorkstationUnlockLogon),
            "native message type must follow the Windows-provided usage scenario");
        require(native->LogonId.LowPart == 0 && native->LogonId.HighPart == 0, "Winlogon must supply the native logon ID");
        std::size_t offset = sizeof(*native);
        require(packedString(serialized, native->Logon.LogonDomainName, offset) == L"TEST-PC", "local domain changed");
        require(packedString(serialized, native->Logon.UserName, offset) == L"élise 用户", "Unicode local username changed");
        auto secret = packedString(serialized, native->Logon.Password, offset);
        require(offset == serialized.bytes && secret != password, "serialized password must be protected without trailing data");
        CRED_PROTECTION_TYPE protection{};
        require(CredIsProtectedW(secret.data(), &protection) && protection != CredUnprotected,
            "local password must use Windows credential protection");
        DWORD chars = 0;
        require(!CredUnprotectW(FALSE, secret.data(), static_cast<DWORD>(secret.size() + 1), nullptr, &chars) &&
            GetLastError() == ERROR_INSUFFICIENT_BUFFER && chars > 0, "protected password must be readable in its own logon session");
        std::vector<wchar_t> plain(chars);
        require(CredUnprotectW(FALSE, secret.data(), static_cast<DWORD>(secret.size() + 1), plain.data(), &chars) &&
            std::wcscmp(plain.data(), password) == 0, "password protection changed the original password");
        SecureZeroMemory(plain.data(), plain.size() * sizeof(wchar_t));
        SecureZeroMemory(secret.data(), secret.size() * sizeof(wchar_t));
    }
    for (const auto& name : {std::wstring{}, std::wstring(L"user"), std::wstring(L"\\user"),
        std::wstring(L"TEST-PC\\"), std::wstring(L"TEST-PC\\user\\other"), std::wstring(L"PC\\user\0extra", 13)}) {
        Serialization invalid;
        require(serializePassword(name, identity.providerId, password, CPUS_LOGON, &invalid.value, &invalid.bytes) == E_INVALIDARG &&
            !invalid.value && invalid.bytes == 0, "malformed local names must not return credentials");
    }
    for (const auto scenario : {CPUS_INVALID, CPUS_CREDUI, CPUS_CHANGE_PASSWORD, CPUS_PLAP}) {
        Serialization invalid;
        require(serializePassword(identity.qualifiedUserName, identity.providerId, password, scenario,
            &invalid.value, &invalid.bytes) == E_INVALIDARG && !invalid.value && invalid.bytes == 0,
            "unsupported scenarios must not serialize a password");
    }
    wchar_t empty[] = L"";
    Serialization invalid;
    require(serializePassword(identity.qualifiedUserName, identity.providerId, empty, CPUS_LOGON,
        &invalid.value, &invalid.bytes) == E_INVALIDARG, "empty passwords are unsupported");
    require(serializePassword(identity.qualifiedUserName, identity.providerId, {}, CPUS_LOGON,
        &invalid.value, &invalid.bytes) == E_INVALIDARG, "missing passwords must reject");
    wchar_t unterminated[]{L'x', L'y'};
    require(serializePassword(identity.qualifiedUserName, identity.providerId, unterminated, CPUS_LOGON,
        &invalid.value, &invalid.bytes) == E_INVALIDARG && !invalid.value && invalid.bytes == 0,
        "unterminated password buffers must reject without scanning past their bounds");
    wchar_t embeddedNul[]{L'x', L'\0', L'y', L'\0'};
    require(serializePassword(identity.qualifiedUserName, identity.providerId, embeddedNul, CPUS_LOGON,
        &invalid.value, &invalid.bytes) == E_INVALIDARG, "embedded NUL must not truncate a password");
    std::wstring tooLong(unlock_windows::saved_credential::kMaxPasswordChars + 1, L'x');
    require(serializePassword(identity.qualifiedUserName, identity.providerId,
        std::span<wchar_t>{tooLong.data(), tooLong.size() + 1}, CPUS_LOGON,
        &invalid.value, &invalid.bytes) == E_INVALIDARG, "passwords must respect the vault limit");
    require(serializePassword(identity.qualifiedUserName, identity.providerId, password, CPUS_LOGON,
        nullptr, &invalid.bytes) == E_POINTER, "missing output pointers must reject");

    // MSA retains the native protected ID-provider format rather than the local KERB structure.
    for (const auto scenario : {CPUS_LOGON, CPUS_UNLOCK_WORKSTATION}) {
        Serialization online;
        require(serializePassword(L"MicrosoftAccount\\test@example.invalid", GUID{}, password, scenario,
            &online.value, &online.bytes) == S_OK && online.bytes > sizeof(ULONG), "MSA packing regressed");
        ULONG version = 0;
        std::memcpy(&version, online.value, sizeof(version));
        require(version == SEC_WINNT_AUTH_IDENTITY_VERSION_2, "MSA must keep SEC_WINNT_AUTH_IDENTITY_EX2 serialization");
        DWORD userChars = 0, domainChars = 0, passwordChars = 0;
        require(!CredUnPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS, online.value, online.bytes,
            nullptr, &userChars, nullptr, &domainChars, nullptr, &passwordChars) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
            "Windows must recognize and decrypt the protected MSA buffer");
        std::vector<wchar_t> user(userChars), domain(domainChars), secret(passwordChars);
        require(CredUnPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS, online.value, online.bytes,
            user.data(), &userChars, domain.data(), &domainChars, secret.data(), &passwordChars), "MSA buffer must unpack");
        SecureZeroMemory(secret.data(), secret.size() * sizeof(wchar_t));
    }
    SecureZeroMemory(password, sizeof(password));
}

void testApprovalRounds() {
    using namespace unlock_windows::saved_credential;
    using namespace unlock_windows::credential_provider;
    using Stage = AuthenticationStage;
    using Kind = ApprovalReply;
    const auto run = [](bool enabled, Kind kind, Stage stage, bool valid = true) {
        ApprovalRound round;
        int calls = 0;
        const auto hr = pollApproval(enabled, [&](Operation operation, Packet& reply) -> HRESULT {
            ++calls;
            require(operation == (enabled ? Operation::pollAutomaticApproval : Operation::pollApproval),
                "manual polls cannot ask to begin automatic verification");
            if (kind == Kind::offer) {
                require(encodeAutoSubmitOffer({{}, 101}, reply.payload), "offer fixture");
            } else {
                AuthenticationStatus status;
                status.stage = stage;
                if (stage != Stage::idle) {
                    status.requestId = "12345678-1234-1234-1234-123456789abc";
                    status.deadline = 200;
                }
                if (stage == Stage::failed) status.failure = AuthenticationFailure::expired;
                require(encodeAuthenticationStatus(status, reply.payload), "status fixture");
            }
            reply.payload.value.insert(reply.payload.value.begin(), static_cast<std::uint8_t>(kind));
            return S_OK;
        }, round);
        require(calls == 1 && SUCCEEDED(hr) == valid, "each approval round must use exactly one verified request");
        if (!valid) require(!round.status && !round.offer && !round.automaticStarted, "unexpected reply authorized a request");
        return round;
    };
    const auto start = run(true, Kind::automaticStarted, Stage::verifying);
    require(start.needsUiUpdate() && start.automaticStarted && start.status && !start.offer && start.pollInterval() == 100, "only an acknowledged wake enters waiting");
    for (const bool enabled : {false, true}) {
        for (const auto stage : {Stage::idle, Stage::verifying, Stage::approved, Stage::failed, Stage::consumed, Stage::completed}) {
            const auto sample = run(enabled, Kind::status, stage);
            require(!sample.offer && !sample.automaticStarted && sample.status && sample.status->stage == stage,
                "a status cannot start an attempt or become a one-time offer");
            const bool active = stage == Stage::verifying || stage == Stage::approved;
            require(sample.pollInterval() == (active ? 100u : 500u), "approval fallback cadence changed");
            const bool actionable = stage == Stage::idle || stage == Stage::failed || stage == Stage::consumed;
            require(sample.needsUiUpdate() == actionable, "only actionable status changes need a UI message");
        }
        const auto offer = run(enabled, Kind::offer, Stage::approved);
        require(offer.needsUiUpdate() && offer.offer && offer.offer->expiresAt == 101 && !offer.automaticStarted && offer.pollInterval() == 100,
            "fast manual and automatic approvals need no trailing status query");
    }
    run(false, Kind::automaticStarted, Stage::verifying, false);
    run(true, Kind::automaticStarted, Stage::approved, false);
    run(true, static_cast<Kind>(99), Stage::verifying, false);
    ApprovalRound round = start;
    for (const auto size : {0u, 1u, 24u, 26u, 49u}) {
        require(FAILED(pollApproval(true, [size](Operation, Packet& reply) -> HRESULT {
            reply.payload.value.assign(size, static_cast<std::uint8_t>(Kind::offer));
            return S_OK;
        }, round)) && !round.status && !round.offer && !round.automaticStarted, "invalid offer size must fail closed");
    }
    require(FAILED(pollApproval(true, [](Operation, Packet& reply) -> HRESULT {
        reply.result = Result::rejected;
        return S_OK;
    }, round)) && !round.offer, "rejection cannot authorize a submission");
    require(FAILED(pollApproval(true, [](Operation, Packet&) -> HRESULT { return E_ACCESSDENIED; }, round)) &&
        !round.offer && round.needsUiUpdate() && round.pollInterval() == 500, "transport failure cannot authorize a submission");
}

void testAutomaticUnlockEvents() {
    using unlock_windows::saved_credential::AutomaticUnlockState;
    using Event = unlock_windows::saved_credential::AutomaticUnlockEvent;
    const auto check = [](std::initializer_list<Event> events, bool expected, const char* message) {
        AutomaticUnlockState state;
        for (auto event : events) state.observe(event);
        require(state.eligible(true, true) == expected, message);
        if (expected) {
            require(!state.eligible(false, true), "default-off policy must deny");
            require(!state.eligible(true, false), "unlocked physical console must deny");
            require(state.consume(true, true, true), "eligible wake must be consumable");
            require(!state.consume(true, true, true), "same wake must not be consumed twice");
            state.observe(Event::userResume);
            state.observe(Event::displayOn);
            state.observe(Event::lock);
            require(!state.eligible(true, true), "duplicate wake/lock notifications must not retry");
        }
    };
    check({}, false, "initial sign-in must deny");
    check({Event::lock}, false, "Win+L alone must not arm an attempt");
    check({Event::lock, Event::displayOn}, false, "initial display-on without off must deny");
    check({Event::userResume, Event::lock}, false, "resume without observed sleep must deny");
    check({Event::lock, Event::suspend, Event::backgroundResume}, false,
        "unattended background resume must not arm an attempt");
    check({Event::displayOff, Event::displayOn, Event::lock}, false,
        "unlocked display wake must not arm a later Win+L");
    check({Event::lock, Event::displayOff, Event::displayOn}, true, "locked display wake must qualify");
    check({Event::lock, Event::lock}, false,
        "repeated observations of an already locked console cannot create a wake ticket");
    check({Event::lock, Event::displayOff, Event::lock, Event::displayOn}, true,
        "observing the current locked console must preserve a pending display wake");
    check({Event::displayOff, Event::lock, Event::displayOn}, true,
        "lock after display-off must preserve the off state");
    check({Event::lock, Event::suspend, Event::userResume}, true,
        "user sleep/resume must work without separate display notifications");
    check({Event::suspend, Event::userResume, Event::lock}, true,
        "lock delivered after user resume must preserve the wake ticket");
    check({Event::displayOff, Event::suspend, Event::backgroundResume, Event::displayOn, Event::lock}, true,
        "display wake before delayed lock must preserve the sleep wake ticket");
    check({Event::suspend, Event::lock, Event::displayOff, Event::displayOn}, false,
        "suspended machine cannot authorize until resume");
    check({Event::suspend, Event::lock, Event::displayOff, Event::displayOn, Event::backgroundResume}, true,
        "resume delivered after display-on must preserve the visible wake ticket");
    check({Event::lock, Event::suspend, Event::userResume, Event::reset, Event::lock}, false,
        "session reset must discard the previous wake ticket");
    check({Event::lidClosed, Event::lock, Event::suspend, Event::userResume}, false,
        "mouse wake while the lid stays closed must not qualify");
    check({Event::lidClosed, Event::lock, Event::displayOff, Event::displayOn}, false,
        "display wake cannot bypass the closed lid");
    check({Event::lidClosed, Event::reset, Event::lock, Event::suspend, Event::userResume}, false,
        "session reset must not forget the closed lid");
    check({Event::lidClosed, Event::lidOpened, Event::lock}, false,
        "initial open-lid notification and Win+L alone cannot arm unlock");
    check({Event::lidClosed, Event::lock, Event::suspend, Event::lidOpened, Event::userResume}, true,
        "opening the lid and waking from sleep must qualify");
    check({Event::lidClosed, Event::lock, Event::suspend, Event::userResume, Event::lidOpened}, true,
        "late lid-open notification must allow the pending wake");
    AutomaticUnlockState lateLock;
    require(!lateLock.observe(Event::suspend) && !lateLock.observe(Event::userResume),
        "wake must wait for a confirmed lock");
    require(lateLock.observe(Event::lock) && !lateLock.observe(Event::lock),
        "maintenance discovering a late lock should wake the provider exactly once");
    require(!lateLock.consume(true, false, true) && !lateLock.consume(true, true, false) &&
        lateLock.consume(true, true, true) && !lateLock.observe(Event::lock),
        "the hint must neither consume a ticket nor bypass policy or console checks");
    AutomaticUnlockState closed;
    closed.observe(Event::lidClosed);
    closed.observe(Event::suspend);
    closed.observe(Event::userResume);
    require(!closed.observe(Event::lock) && closed.observe(Event::lidOpened) && !closed.observe(Event::lock),
        "a recovered lock cannot signal through a closed lid");
    AutomaticUnlockState inFlight;
    inFlight.observe(Event::lock);
    inFlight.observe(Event::displayOff);
    inFlight.observe(Event::displayOn);
    const auto originalEpoch = inFlight.lidEpoch();
    require(inFlight.consume(true, true, true), "open-lid attempt must start");
    require(inFlight.acceptsLidEpoch(originalEpoch, true), "started attempt remains valid with lid open");
    require(!inFlight.acceptsLidEpoch(originalEpoch, false),
        "disabling automatic unlock must reject an in-flight attempt");
    inFlight.observe(Event::lidClosed);
    require(!inFlight.acceptsLidEpoch(originalEpoch, true), "closing lid must revoke an in-flight attempt");
    inFlight.observe(Event::lidOpened);
    require(!inFlight.acceptsLidEpoch(originalEpoch, true), "quick reopen must not revive a revoked attempt");
    require(!inFlight.eligible(true, true), "reopening alone must not restore the consumed ticket");
    inFlight.observe(Event::displayOff);
    inFlight.observe(Event::displayOn);
    const auto freshEpoch = inFlight.lidEpoch();
    require(inFlight.consume(true, true, true) && inFlight.acceptsLidEpoch(freshEpoch, true),
        "fresh wake after reopening must allow a new attempt");
    inFlight.observe(Event::lidClosed);
    require(inFlight.consume(false, true, true), "manual Unlock must remain available with lid closed");
    AutomaticUnlockState manual;
    manual.observe(Event::lock);
    manual.observe(Event::suspend);
    manual.observe(Event::backgroundResume);
    require(manual.consume(false, true, true), "manual Unlock remains available before automatic wake");
    manual.observe(Event::userResume);
    manual.observe(Event::displayOn);
    require(!manual.eligible(true, true), "manual Unlock must consume delayed wake notifications too");
}

void testCredentialWake() {
    using namespace unlock_windows::saved_credential;
    // Validate the actual production descriptor without requiring this
    // test runner to be LocalSystem or creating any named global object.
    const auto accepts = [](const wchar_t* sddl) {
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        require(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &descriptor, nullptr),
            "fixture descriptor must parse");
        const auto valid = systemOnlyWakeDescriptor(descriptor);
        LocalFree(descriptor);
        return valid;
    };
    require(accepts(kCredentialWakeSddl), "SYSTEM-only service event descriptor accepted");
    require(!accepts(L"O:BAD:P(A;;GA;;;SY)"), "different owner rejected");
    require(!accepts(L"O:SYD:P(A;;GA;;;SY)(A;;GR;;;AU)"), "additional reader rejected");
    require(!accepts(L"O:SYD:P(A;;GA;;;WD)"), "world access rejected");
    require(!systemOnlyWakeDescriptor(nullptr), "missing descriptor rejected");
    SECURITY_DESCRIPTOR empty{};
    ACL emptyAcl{};
    alignas(DWORD) BYTE systemSid[SECURITY_MAX_SID_SIZE]{};
    DWORD sidSize = sizeof(systemSid);
    require(CreateWellKnownSid(WinLocalSystemSid, nullptr, systemSid, &sidSize) &&
        InitializeSecurityDescriptor(&empty, SECURITY_DESCRIPTOR_REVISION) &&
        SetSecurityDescriptorOwner(&empty, systemSid, FALSE) &&
        InitializeAcl(&emptyAcl, sizeof(emptyAcl), ACL_REVISION) &&
        SetSecurityDescriptorDacl(&empty, TRUE, &emptyAcl, FALSE) &&
        !systemOnlyWakeDescriptor(&empty), "empty ACL rejected");

    wchar_t a[96]{}, b[96]{};
    require(credentialWakeName(1, a) && credentialWakeName(2, b) && std::wcscmp(a,b) != 0 &&
        !credentialWakeName(0xffffffff, a), "event address scoped to a valid console session");
    const HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    const HANDLE hint = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    require(stop && hint, "unnamed test events available");
    require(waitForCredentialWake(stop, hint, 0) == WAIT_TIMEOUT, "no hint uses normal timeout");
    require(SetEvent(hint) && waitForCredentialWake(stop, hint, 100) == WAIT_OBJECT_0 + 1,
        "a pending notification wakes the query worker");
    require(waitForCredentialWake(stop, hint, 0) == WAIT_TIMEOUT, "auto-reset consumes one coalesced notification");
    require(waitForCredentialWake(stop, nullptr, 0) == WAIT_TIMEOUT, "missing optional event leaves timer");
    require(SetEvent(stop) && SetEvent(hint) && waitForCredentialWake(stop, hint, 0) == WAIT_OBJECT_0,
        "stop must still take precedence over simultaneous hints");
    CloseHandle(hint);
    CloseHandle(stop);
}

void run() {
    testApprovalRounds();
    testAutomaticUnlockEvents();
    testCredentialWake();
    const auto comResult = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    require(SUCCEEDED(comResult), "CoInitializeEx failed");
    testPasswordSerialization();

    const auto dllPath = moduleDirectory() + unlock::components::kCredentialProviderFile;
    const auto module = LoadLibraryW(dllPath.c_str());
    require(module != nullptr, "could not load Credential Provider prototype DLL");

    const auto getClassObject = reinterpret_cast<GetClassObject>(
        GetProcAddress(module, "DllGetClassObject")
    );
    const auto canUnloadNow = reinterpret_cast<CanUnloadNow>(
        GetProcAddress(module, "DllCanUnloadNow")
    );
    require(getClassObject != nullptr, "DllGetClassObject is not exported");
    require(canUnloadNow != nullptr, "DllCanUnloadNow is not exported");

    IClassFactory* factory = nullptr;
    require(
        SUCCEEDED(getClassObject(
            kUnlockCredentialProviderClsid,
            __uuidof(IClassFactory),
            reinterpret_cast<void**>(&factory)
        )),
        "class factory could not be created"
    );

    ICredentialProvider* provider = nullptr;
    require(
        SUCCEEDED(factory->CreateInstance(
            nullptr,
            __uuidof(ICredentialProvider),
            reinterpret_cast<void**>(&provider)
        )),
        "Credential Provider could not be instantiated"
    );
    factory->Release();

    require(
        provider->SetUsageScenario(CPUS_UNLOCK_WORKSTATION, 0) == S_OK,
        "unlock workstation usage scenario was rejected"
    );
    require(
        provider->SetUsageScenario(CPUS_LOGON, 0) == S_OK,
        "Windows 10+ logon/unlock usage scenario was rejected"
    );
    require(
        provider->SetUsageScenario(CPUS_CREDUI, 0) == E_NOTIMPL,
        "CredUI usage scenario was unexpectedly enabled"
    );

    ICredentialProviderSetUserArray* setUserArray = nullptr;
    require(
        provider->QueryInterface(
            __uuidof(ICredentialProviderSetUserArray),
            reinterpret_cast<void**>(&setUserArray)
        ) == S_OK,
        "V2 user-array interface is missing"
    );
    IUnknown* primary = nullptr;
    IUnknown* secondary = nullptr;
    require(provider->QueryInterface(IID_IUnknown, reinterpret_cast<void**>(&primary)) == S_OK &&
        setUserArray->QueryInterface(IID_IUnknown, reinterpret_cast<void**>(&secondary)) == S_OK &&
        primary && primary == secondary, "both provider interfaces must have the same COM identity");
    primary->Release();
    secondary->Release();
    void* unsupported = provider;
    require(setUserArray->QueryInterface(__uuidof(IClassFactory), &unsupported) == E_NOINTERFACE && !unsupported,
        "a provider must never expose the class factory interface");
    TestUserArray users(L"S-1-5-21-1000-1000-1000-1001");
    require(
        setUserArray->SetUserArray(&users) == S_OK,
        "Credential Provider rejected the user array"
    );
    setUserArray->Release();

    DWORD fieldCount = 0;
    require(provider->GetFieldDescriptorCount(&fieldCount) == S_OK && fieldCount == 5,
        "unexpected Credential Provider field count");

    DWORD credentialCount = 0;
    DWORD defaultIndex = 0;
    BOOL autoLogon = TRUE;
    require(
        provider->GetCredentialCount(&credentialCount, &defaultIndex, &autoLogon) == S_OK &&
            credentialCount == 0 && defaultIndex == CREDENTIAL_PROVIDER_NO_DEFAULT && autoLogon == FALSE,
        "unexpected Credential Provider credential count"
    );

    TestEvents events;
    for (unsigned int cycle = 0; cycle < 2; ++cycle) {
        require(provider->Advise(&events, 42) == S_OK, "automatic submission advice failed");
        require(provider->GetCredentialCount(&credentialCount, &defaultIndex, &autoLogon) == S_OK &&
            defaultIndex == CREDENTIAL_PROVIDER_NO_DEFAULT && autoLogon == FALSE && events.changes == 0,
            "advice must not auto-submit without a service offer");
        require(provider->UnAdvise() == S_OK && events.references == 1,
            "unadvice must release the callback and permit another advice cycle");
    }

    ICredentialProviderCredential* credential = nullptr;
    require(provider->GetCredentialAt(0, &credential) == E_INVALIDARG && credential == nullptr,
        "a synthetic user without verified locked console identity must have no tile");

    CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR* descriptor = nullptr;
    require(provider->GetFieldDescriptorAt(0, &descriptor) == S_OK, "logo field missing");
    require(descriptor->cpft == CPFT_TILE_IMAGE &&
        IsEqualGUID(descriptor->guidFieldType, CPFG_CREDENTIAL_PROVIDER_LOGO),
        "provider logo must not replace the account photo");
    CoTaskMemFree(descriptor->pszLabel);
    CoTaskMemFree(descriptor);
    const auto logo = static_cast<HBITMAP>(LoadImageW(module, MAKEINTRESOURCEW(IDB_UNLOCK_TILE),
        IMAGE_BITMAP, 0, 0, LR_CREATEDIBSECTION));
    require(logo != nullptr, "embedded tile bitmap missing");
    BITMAP image{};
    require(GetObjectW(logo, sizeof(image), &image) != 0 && image.bmWidth == 72 && image.bmHeight == 72,
        "tile bitmap dimensions changed");
    DeleteObject(logo);
    descriptor = nullptr;
    require(provider->GetFieldDescriptorAt(1, &descriptor) == S_OK &&
        descriptor->cpft == CPFT_LARGE_TEXT, "title field missing");
    require(descriptor->pszLabel != nullptr &&
        std::wcscmp(descriptor->pszLabel, L"Unlock with iPhone\u00ae") == 0,
        "provider title must use the user-facing iPhone name and registered symbol");
    CoTaskMemFree(descriptor->pszLabel);
    CoTaskMemFree(descriptor);
    provider->Release();
    require(canUnloadNow() == S_OK, "Credential Provider DLL still has live objects");
    FreeLibrary(module);
    CoUninitialize();
}

} // namespace

int main() {
    try {
        run();
        return 0;
    } catch (const std::exception& error) {
        return std::fprintf(stderr, "Credential Provider test failed: %s\n", error.what()), 1;
    }
}
