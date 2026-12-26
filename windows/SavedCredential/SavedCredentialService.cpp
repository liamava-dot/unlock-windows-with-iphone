// Created by Rui MA on 30 Sep 2026
// Modified by Liam on 27 Oct 2026

#include <initguid.h>
#include "../TokenUserSid.h"
#include "SavedCredentialIpc.h"
#include "CredentialWake.h"
#include "AutomaticUnlock.h"
#include "SavedCredentialVault.h"
#include "LastUnlock.h"
#include "EnrollmentStore.h"
#include "../Bluetooth/SystemBleSession.h"
#include "../Bluetooth/ChangeNotification.h"
#include "../Bluetooth/PresenceAuthorization.h"
#include "../ConsoleSession.h"
#include "../Setup/SetupIdentity.h"

#include <WtsApi32.h>
#include <lm.h>
#include <bcrypt.h>
#include <sddl.h>
#include <identitystore.h>
#include <propsys.h>
#include <propkey.h>
#include <powrprof.h>

#include <array>
#include <algorithm>
#include <cctype>
#include <chrono>
#include <atomic>
#include <cstring>
#include <cwchar>
#include <exception>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>
#include <winrt/base.h>

namespace {

using namespace unlock_windows::saved_credential;
constexpr ULONGLONG kSnapshotLifetimeMs = 5 * 60 * 1000;

std::atomic_bool gStopping{false};
std::atomic<ULONGLONG> gConsoleGeneration{0};
std::atomic<ULONGLONG> gIdentityGeneration{0};
std::atomic<ULONGLONG> gUnlockHistoryGeneration{0};
std::atomic<ULONGLONG> gConnectionGeneration{0};
std::atomic_bool gSuspended{false};
// Locking alone never arms an attempt; wake tickets survive delayed lock events.
AutomaticUnlockState gAutomaticUnlock;
std::atomic<DWORD> gObservedConsoleSession{0xffffffff};
std::atomic_bool gPipeFailed{false};
SERVICE_STATUS_HANDLE gStatusHandle = nullptr;
SERVICE_STATUS gStatus{};
HANDLE gPipeStopEvent = nullptr;
void stopPipe();
class Handler;
std::mutex gHandlerMutex;
Handler* gHandler = nullptr;

void fail(const char* message) { throw std::runtime_error(message); }

struct Handle final {
    HANDLE value = nullptr;
    explicit Handle(HANDLE handle = nullptr) : value(handle) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& other) noexcept : value(other.value) { other.value = nullptr; }
    Handle& operator=(Handle&& other) noexcept {
        if (this != &other) {
            if (value != nullptr && value != INVALID_HANDLE_VALUE) CloseHandle(value);
            value = other.value;
            other.value = nullptr;
        }
        return *this;
    }
    ~Handle() { if (value != nullptr && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};

class CredentialWakeSignal final {
public:
    // Called only after LogonUI passes the original locked-console/identity
    // status checks. A failed security check must never take unlock offline.
    void prepare(DWORD session) noexcept {
        try {
            std::lock_guard lock(mutex_);
            if (session == session_) return;
            session_ = session;
            event_ = Handle(createCredentialWake(session));
            if (!event_.value) OutputDebugStringW(L"[SavedCredential] optional query wake unavailable; retain polling\n");
        } catch (...) { OutputDebugStringW(L"[SavedCredential] query wake preparation failed\n"); }
    }

    void signal(DWORD session) noexcept {
        try {
            std::lock_guard lock(mutex_);
            if (session != session_) return;
            if (event_.value && SetEvent(event_.value)) return;
            // A missed notification permits one new attempt on the next
            // verified query. Idle polling cannot cause a retry loop.
            if (event_.value) OutputDebugStringW(L"[SavedCredential] query wake signal failed; retain polling\n");
            event_ = Handle{};
            session_ = 0xffffffff;
        } catch (...) { OutputDebugStringW(L"[SavedCredential] query wake signal failed\n"); }
    }

private:
    std::mutex mutex_;
    DWORD session_ = 0xffffffff;
    Handle event_;
};

template<class T> T tokenInfo(HANDLE token, TOKEN_INFORMATION_CLASS field) {
    T value{};
    DWORD bytes = 0;
    if (!GetTokenInformation(token, field, &value, sizeof(value), &bytes) || bytes != sizeof(value))
        fail("saved credential token information query failed");
    return value;
}

std::wstring sidText(PSID sid) {
    LPWSTR raw = nullptr;
    if (!ConvertSidToStringSidW(sid, &raw)) fail("saved credential SID conversion failed");
    const std::wstring result(raw);
    LocalFree(raw);
    return result;
}

std::wstring tokenSid(const HANDLE token) {
    unlock_windows::TokenUserSid user;
    const auto sid = user.read(token);
    if (!sid) fail("saved credential token SID missing");
    return sidText(sid);
}

bool elevatedAdmin(const HANDLE token) {
    if (!tokenInfo<TOKEN_ELEVATION>(token, TokenElevation).TokenIsElevated) return false;
    PSID administrators = nullptr;
    if (!ConvertStringSidToSidW(L"S-1-5-32-544", &administrators)) fail("saved credential Administrators SID unavailable");
    BOOL member = FALSE;
    const BOOL checked = CheckTokenMembership(token, administrators, &member);
    LocalFree(administrators);
    if (!checked) fail("saved credential administrator membership check failed");
    return member != FALSE;
}

std::wstring processImage(const HANDLE process) {
    std::wstring path(32768, L'\0');
    DWORD length = static_cast<DWORD>(path.size());
    if (!QueryFullProcessImageNameW(process, 0, path.data(), &length)) {
        fail("saved credential client image query failed");
    }
    path.resize(length);
    return path;
}

std::wstring expectedLogonUi() {
    wchar_t systemDirectory[MAX_PATH]{};
    const UINT length = GetSystemDirectoryW(systemDirectory, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) fail("saved credential System32 path unavailable");
    return std::wstring(systemDirectory) + L"\\LogonUI.exe";
}

struct Client final {
    Handle process;
    ULONG pid = 0;
    std::wstring userSid;
    DWORD session = 0xffffffff;
    bool logonUi = false;
    bool admin = false;
};

Client inspectClient(const HANDLE pipe) {
    ULONG pid = 0;
    ULONG pipeSession = 0xffffffff;
    if (!GetNamedPipeClientProcessId(pipe, &pid) ||
        !GetNamedPipeClientSessionId(pipe, &pipeSession)) fail("saved credential pipe client identity unavailable");
    Client client;
    client.pid = pid;
    client.process.value = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
    if (client.process.value == nullptr) fail("saved credential client process cannot be pinned");
    Handle processToken;
    if (!OpenProcessToken(client.process.value, TOKEN_QUERY, &processToken.value)) {
        fail("saved credential process token unavailable");
    }
    DWORD processSession = 0xffffffff;
    if (!ProcessIdToSessionId(pid, &processSession)) fail("saved credential process session unavailable");

    if (!ImpersonateNamedPipeClient(pipe)) fail("saved credential pipe impersonation failed");
    Handle pipeToken;
    const bool opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &pipeToken.value);
    const DWORD openError = opened ? ERROR_SUCCESS : GetLastError();
    if (!RevertToSelf()) std::terminate();
    if (!opened) {
        SetLastError(openError);
        fail("saved credential actual pipe client token unavailable");
    }
    const auto processSid = tokenSid(processToken.value);
    client.userSid = tokenSid(pipeToken.value);
    const LUID processLogon = tokenInfo<TOKEN_STATISTICS>(processToken.value, TokenStatistics).AuthenticationId;
    const LUID pipeLogon = tokenInfo<TOKEN_STATISTICS>(pipeToken.value, TokenStatistics).AuthenticationId;
    client.session = tokenInfo<DWORD>(pipeToken.value, TokenSessionId);
    if (processSid != client.userSid || processSession != pipeSession ||
        client.session != processSession ||
        processLogon.LowPart != pipeLogon.LowPart ||
        processLogon.HighPart != pipeLogon.HighPart) {
        fail("saved credential process and pipe token identity differ");
    }
    client.logonUi = client.userSid == L"S-1-5-18" &&
        _wcsicmp(processImage(client.process.value).c_str(), expectedLogonUi().c_str()) == 0;
    client.admin = client.userSid != L"S-1-5-18" && elevatedAdmin(pipeToken.value);
    return client;
}

struct Console final {
    DWORD session = 0xffffffff;
    std::wstring sid;
    bool locked = false;
    LUID logonId{};
};

Console currentConsole() {
    Console result;
    result.session = WTSGetActiveConsoleSessionId();
    if (result.session == 0xffffffff) fail("saved credential physical console unavailable");
    Handle userToken;
    if (!WTSQueryUserToken(result.session, &userToken.value)) fail("existing console user token unavailable");
    if (tokenInfo<DWORD>(userToken.value, TokenSessionId) != result.session) fail("console user token session differs");
    result.sid = tokenSid(userToken.value);
    result.logonId = tokenInfo<TOKEN_STATISTICS>(userToken.value, TokenStatistics).AuthenticationId;
    struct SessionMemory final {
        LPWSTR value = nullptr;
        ~SessionMemory() { if (value) WTSFreeMemory(value); }
    } memory;
    DWORD bytes = 0;
    if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, result.session,
            WTSSessionInfoEx, &memory.value, &bytes)) fail("saved credential console lock-state query failed");
    result.locked = unlock_windows::consoleLocked(memory.value, bytes, result.session);
    if (WTSGetActiveConsoleSessionId() != result.session) fail("physical console changed during token validation");
    return result;
}

Identity consoleIdentity(const Console& console) {
    PSID rawSid = nullptr;
    winrt::check_bool(ConvertStringSidToSidW(console.sid.c_str(), &rawSid));
    struct Sid final { PSID value; ~Sid() { LocalFree(value); } } ownedSid{rawSid};
    DWORD nameChars = 0, domainChars = 0;
    SID_NAME_USE use{};
    if (LookupAccountSidW(nullptr, rawSid, nullptr, &nameChars, nullptr, &domainChars, &use) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER || nameChars == 0)
        fail("Windows console account name lookup failed");
    std::vector<wchar_t> accountName(nameChars), domainName(domainChars);
    winrt::check_bool(LookupAccountSidW(nullptr, rawSid, accountName.data(), &nameChars,
        domainName.data(), &domainChars, &use));
    if (use != SidTypeUser || domainChars == 0) fail("Windows console account is not a named user");
    struct UserInfo final {
        LPBYTE value = nullptr;
        ~UserInfo() { if (value) NetApiBufferFree(value); }
    } localInfo, userInfo;
    const auto localStatus = NetUserGetInfo(nullptr, accountName.data(), 23, &localInfo.value);
    if (localStatus != NERR_Success)
        throw std::runtime_error("Windows local account query failed (Win32 " + std::to_string(localStatus) + ").");
    if (!localInfo.value) fail("Windows local account query returned no account information");
    const auto* local = reinterpret_cast<const USER_INFO_23*>(localInfo.value);
    if (!local->usri23_user_sid || sidText(local->usri23_user_sid) != console.sid)
        fail("Windows local account does not match the console token");
    const auto status = NetUserGetInfo(nullptr, accountName.data(), 24, &userInfo.value);
    if (status != NERR_Success)
        throw std::runtime_error("Windows online identity query failed (Win32 " + std::to_string(status) + ").");
    if (!userInfo.value) fail("Windows online identity query returned no account information");
    const auto* online = reinterpret_cast<const USER_INFO_24*>(userInfo.value);
    if (!online->usri24_internet_identity)
        return localAccountIdentity(console.sid, domainName.data(), accountName.data());
    if (!online->usri24_user_sid || sidText(online->usri24_user_sid) != console.sid ||
        !online->usri24_internet_provider_name || !*online->usri24_internet_provider_name ||
        !online->usri24_internet_principal_name || !*online->usri24_internet_principal_name)
        fail("Windows online identity is incomplete or does not match the console token");
    const std::wstring qualifiedName = std::wstring(online->usri24_internet_provider_name) +
        L"\\" + online->usri24_internet_principal_name;

    winrt::init_apartment(winrt::apartment_type::multi_threaded);
    struct Apartment final { ~Apartment() { winrt::uninit_apartment(); } } apartment;
    winrt::com_ptr<IIdentityStore> store;
    winrt::check_hresult(CoCreateInstance(__uuidof(CoClassIdentityStore), nullptr, CLSCTX_INPROC_SERVER,
        __uuidof(IIdentityStore), store.put_void()));
    winrt::com_ptr<IEnumUnknown> identities;
    winrt::check_hresult(store->EnumerateIdentities(IDENTITIES_ALL, nullptr, nullptr, identities.put()));
    struct Property final {
        PROPVARIANT value{};
        ~Property() { PropVariantClear(&value); }
    };
    std::optional<Identity> result;
    for (;;) {
        winrt::com_ptr<IUnknown> item;
        const HRESULT next = identities->Next(1, item.put(), nullptr);
        winrt::check_hresult(next);
        if (next == S_FALSE) break;
        const auto properties = item.as<IPropertyStore>();
        Property sid, provider;
        winrt::check_hresult(properties->GetValue(PKEY_Identity_PrimarySid, &sid.value));
        if (sid.value.vt != VT_LPWSTR || !sid.value.pwszVal)
            fail("Windows identity store returned an invalid primary SID");
        if (console.sid != sid.value.pwszVal) continue;
        winrt::check_hresult(properties->GetValue(PKEY_Identity_ProviderID, &provider.value));
        if (provider.value.vt != VT_CLSID || !provider.value.puuid)
            fail("Windows console identity provider ID is unavailable");
        Identity identity{console.sid, qualifiedName, *provider.value.puuid};
        SensitiveBytes encoded;
        if (!encodeIdentity(identity, encoded)) fail("Windows identity properties are invalid");
        if (result && !sameIdentity(*result, identity)) fail("Windows console identity is ambiguous");
        result = std::move(identity);
    }
    if (!result) fail("Windows identity store has no identity for the physical console user");
    return std::move(*result);
}

struct Snapshot final {
    Identity identity;
    DWORD session = 0xffffffff;
    ULONGLONG expiresAt = 0;
    std::array<std::uint8_t, kNonceSize> nonce{};
};

struct ProvisioningIdentity final {
    Identity identity;
    DWORD session = 0xffffffff;
    ULONGLONG generation = 0;
    std::optional<LUID> logonId;
};

struct Grant final {
    Identity identity;
    DWORD session = 0xffffffff;
    ULONGLONG expiresAt = 0;
    std::array<std::uint8_t, kNonceSize> nonce{};
    ULONGLONG consoleGeneration = 0;
    bool autoSubmitOffered = false;
    unlock_windows::system_ble::PresenceAuthorization authorization;
};

struct BleTask final {
    Handle cancelEvent;
    Identity identity;
    DWORD session = 0xffffffff;
    ULONGLONG consoleGeneration = 0;
    ULONGLONG identityGeneration = 0;
    LUID logonId{};
    ULONGLONG started = 0;
    std::string requestId;
    ULONGLONG deadline = 0;
    BindingChange change;
    bool binding = false;
    std::optional<unsigned> automaticLidEpoch;
    std::atomic<bool> cancelled{false};
    std::shared_ptr<unlock_windows::system_ble::Session> connection;
    std::shared_ptr<unlock_windows::system_ble::RssiSampler> sampler;
};
void setText(SensitiveBytes& target, const std::string& value) {
    target.value.assign(value.begin(), value.end());
}

class Handler final {
public:
    Handler() : worker_([this] { workerMain(); }) {
        std::lock_guard lock(gHandlerMutex);
        gHandler = this;
    }
    ~Handler() {
        {
            std::lock_guard lock(gHandlerMutex);
            gHandler = nullptr;
        }
        { std::lock_guard lock(mutex_); stopping_ = true; if (task_) task_->cancelled = true; }
        wake_->notify();
        if (worker_.joinable()) worker_.join();
    }

    void notifyStateChange() noexcept {
        wake_->notify();
        // Power/session notifications have already updated the authoritative
        // wake-ticket state. Waking LogonUI cannot create or consume a ticket.
        credentialWake_.signal(gObservedConsoleSession.load());
    }

    Packet process(const HANDLE pipe, Packet& request) {
        Packet response;
        response.operation = request.operation;
        response.result = Result::rejected;
        try {
            // Pin and verify the caller before taking the BLE worker's lock.
            auto client = inspectClient(pipe);
            std::lock_guard lock(mutex_);
            if (requiresLogonUi(request.operation) && !client.logonUi) {
                if (request.operation == Operation::reportUnlockResult) appendDiagnostic("unlock result rejected: caller is not LogonUI");
                return response;
            }
            if (request.operation == Operation::captureProvisioningIdentity) {
                const DWORD session = WTSGetActiveConsoleSessionId();
                if (!client.logonUi || session == 0xffffffff || client.session != session || removing_)
                    return response;
                Identity identity;
                std::wstring targetSid;
                if (!decodeIdentity(request.payload.value.data(), request.payload.value.size(), identity) ||
                    FAILED(unlock::components::readSetupTargetSid(targetSid)) || identity.sid != targetSid)
                    return response;
                if (WTSGetActiveConsoleSessionId() != session) return response;
                gObservedConsoleSession = session;
                const auto generation = gIdentityGeneration.load();
                if (!provisioning_ || provisioning_->session != session || provisioning_->generation != generation ||
                    !sameIdentity(provisioning_->identity, identity))
                    provisioning_ = ProvisioningIdentity{identity, session, generation, std::nullopt};
                response.result = Result::success;
                return response;
            }
            const auto console = currentConsole();
            if (provisioning_ && (provisioning_->session != console.session ||
                provisioning_->generation != gIdentityGeneration.load() || provisioning_->identity.sid != console.sid ||
                (provisioning_->logonId && (provisioning_->logonId->LowPart != console.logonId.LowPart ||
                    provisioning_->logonId->HighPart != console.logonId.HighPart)))) {
                provisioning_.reset();
                snapshot_.reset();
            }
            gObservedConsoleSession = console.session;
            // Finished history is display-only. Validate it on management reads
            // and during maintenance, without decrypting it on every LogonUI poll.
            if (unlockHistory_.pending() || (unlockHistory_.summary() && !requiresLogonUi(request.operation)))
                refreshUnlockHistory(console, bindingSummary(), vault_.storedIdentity());
            expireRequest(console);
            if (client.session != console.session) return response;
            if (removing_ && request.operation != Operation::clearForRemoval) return response;
            if (request.operation == Operation::reportUnlockResult) {
                UnlockResult result;
                if (!decodeUnlockResult(request.payload.value.data(), request.payload.value.size(), result)) {
                    appendDiagnostic("unlock result rejected: malformed payload");
                    response.result = Result::invalidRequest;
                    return response;
                }
                const auto processState = unlockProcess_.value ? WaitForSingleObject(unlockProcess_.value, 0) : WAIT_OBJECT_0;
                if (processState == WAIT_FAILED) fail("unlock result process wait failed");
                const bool processAlive = processState == WAIT_TIMEOUT;
                if (!unlockHistory_.report(result, client.pid, client.logonUi, processAlive,
                                           consoleIdentity(console), GetTickCount64())) {
                    appendDiagnostic("unlock result rejected: no matching pending claim/process/context");
                    if (!unlockHistory_.pending()) unlockProcess_ = Handle{};
                    return response;
                }
                unlockProcess_ = Handle{};
                appendDiagnostic("native unlock result status=" + std::to_string(result.status) +
                    " substatus=" + std::to_string(result.substatus));
                response.result = Result::success;
                return response;
            }
            if (request.operation == Operation::lastUnlockStatus) {
                if (client.logonUi || console.locked || client.userSid != console.sid ||
                    !request.payload.value.empty() || !verifiedManagementIdentity(console)) return response;
                refreshUnlockHistory(console, bindingSummary(), provisioning_->identity);
                if (!encodeLastUnlock(unlockHistory_.summary(), response.payload)) fail("last unlock encoding failed");
                response.result = Result::success;
                return response;
            }
            if (request.operation == Operation::bindingStatus) {
                if (client.logonUi || console.locked || client.userSid != console.sid ||
                    !request.payload.value.empty() || !verifiedManagementIdentity(console)) return response;
                if (!encodeBindingSummary(bindingSummary(), response.payload)) fail("binding status encoding failed");
                response.result = Result::success;
                return response;
            }
            if (request.operation == Operation::beginBinding || request.operation == Operation::saveThreshold ||
                request.operation == Operation::removeBinding) {
                if (!client.admin || console.locked || !verifiedManagementIdentity(console)) return response;
                if (task_) { response.result = Result::busy; return response; }
                const auto original = bindingSummary();
                if (request.operation == Operation::removeBinding) {
                    BindingRemoval removal;
                    if (!decodeBindingRemoval(request.payload.value.data(), request.payload.value.size(), removal) ||
                        removal.expected != original) return response;
                    auto cancellation = openCancellation(removal.cancelEvent);
                    if (WaitForSingleObject(cancellation.value, 0) != WAIT_TIMEOUT || !verifiedManagementIdentity(console)) return response;
                    enrollmentStore_.remove();
                    clearUnlockHistory();
                    ++gConnectionGeneration;
                    wake_->notify();
                    response.result = Result::success;
                    return response;
                }
                BindingChange change;
                if (!decodeBindingChange(request.payload.value.data(), request.payload.value.size(), change) ||
                    change.expected != original || change.candidate.accountSid != provisioning_->identity.sid) return response;
                const auto stored = vault_.storedIdentity();
                if (!stored || !sameIdentity(*stored, provisioning_->identity)) return response;
                if (request.operation == Operation::saveThreshold) {
                    auto cancellation = openCancellation(change.cancelEvent);
                    auto candidate = change.candidate;
                    candidate.threshold = original.record.threshold;
                    if (original.state != unlock_windows::system_ble::BindingState::bound || candidate != original.record)
                        return response;
                    enrollmentStore_.save(change.candidate, [&] {
                        if (WaitForSingleObject(cancellation.value, 0) != WAIT_TIMEOUT || bindingSummary() != original ||
                            !verifiedManagementIdentity(console)) fail("Threshold cancelled or binding/account changed before commit");
                    });
                    ++gConnectionGeneration;
                    wake_->notify();
                    response.result = Result::success;
                    return response;
                }
                change.candidate.threshold = unlock_windows::system_ble::kDefaultThreshold;
                queueTask(provisioning_->identity, console, std::move(change), true, std::nullopt);
                if (!encodeAuthenticationStatus(managementStatus_, response.payload)) fail("binding task status encoding failed");
                response.result = Result::success;
                return response;
            }
            if (request.operation == Operation::bindingTaskStatus) {
                if (client.logonUi || console.locked || client.userSid != console.sid ||
                    !request.payload.value.empty() || !verifiedManagementIdentity(console)) return response;
                if (!encodeAuthenticationStatus(managementStatus_, response.payload)) fail("binding task status encoding failed");
                response.result = Result::success;
                return response;
            }
            if (request.operation == Operation::serviceDiagnostics) {
                if (client.logonUi || console.locked || client.userSid != console.sid ||
                    !request.payload.value.empty() || !verifiedManagementIdentity(console)) return response;
                if (diagnosticSid_ == console.sid) setText(response.payload, diagnostic_);
                response.result = Result::success;
                return response;
            }
            if (request.operation == Operation::cancelVerification) {
                if (!task_ || request.payload.value.size() != task_->requestId.size() ||
                    std::string(request.payload.value.begin(), request.payload.value.end()) != task_->requestId ||
                    (task_->binding ? client.logonUi || client.userSid != task_->identity.sid || console.locked :
                        !client.logonUi || !console.locked)) return response;
                rejectTask(AuthenticationFailure::cancelled);
                response.result = Result::success;
                return response;
            }
            const auto op = request.operation;
            const bool poll = op == Operation::pollApproval || op == Operation::pollAutomaticApproval;
            if (poll || op == Operation::verificationStatus || op == Operation::takeAutoSubmitOffer ||
                op == Operation::beginVerification || op == Operation::beginAutomaticVerification ||
                op == Operation::captureIdentity || op == Operation::unlockEligibility) {
                Identity identity;
                if (!client.logonUi || !console.locked ||
                    !decodeIdentity(request.payload.value.data(), request.payload.value.size(), identity) ||
                    identity.sid != console.sid) return response;
                if (op == Operation::captureIdentity || op == Operation::unlockEligibility) {
                    const auto stored = vault_.storedIdentity();
                    if (stored && !sameIdentity(*stored, identity)) return response;
                    if (op == Operation::captureIdentity) {
                        if (!captureIdentity(console, identity)) return response;
                        response.payload.value.assign(snapshot_->nonce.begin(), snapshot_->nonce.end());
                    }
                    response.result = Result::success;
                    return response;
                }
                if (op == Operation::beginVerification || op == Operation::beginAutomaticVerification) {
                    response.result = beginVerification(console, identity, op == Operation::beginAutomaticVerification, response.payload);
                    if (response.result == Result::success && !encodeAuthenticationStatus(authenticationStatus_, response.payload))
                        fail("authentication status encoding failed");
                    return response;
                }

                // Inspect the current grant, ticket and status under one lock.
                // A rejected wake still returns the manual request's current status.
                if (op != Operation::takeAutoSubmitOffer) credentialWake_.prepare(console.session);
                auto kind = ApprovalReply::status;
                if (poll) response.payload.value.reserve(1 + kAuthenticationStatusSize);
                if ((poll || op == Operation::takeAutoSubmitOffer) && currentGrant(console, identity) &&
                    !grant_->autoSubmitOffered && bindingMatches()) {
                    if (!encodeAutoSubmitOffer({grant_->nonce, grant_->expiresAt}, response.payload))
                        fail("automatic submission offer encoding failed");
                    grant_->autoSubmitOffered = true;
                    kind = ApprovalReply::offer;
                } else if (op != Operation::takeAutoSubmitOffer) {
                    if (op == Operation::pollAutomaticApproval && !task_ &&
                        beginVerification(console, identity, true, response.payload) == Result::success)
                        kind = ApprovalReply::automaticStarted;
                    const AuthenticationStatus idle;
                    const bool current = authenticationIdentity_ && sameIdentity(identity, *authenticationIdentity_);
                    if (!encodeAuthenticationStatus(current ? authenticationStatus_ : idle, response.payload))
                        fail("authentication status encoding failed");
                }
                if (poll) response.payload.value.insert(response.payload.value.begin(), static_cast<std::uint8_t>(kind));
            } else if (request.operation == Operation::credentialSummary) {
                if (console.locked || client.userSid != console.sid || !request.payload.value.empty() ||
                    !verifiedManagementIdentity(console)) return response;
                const auto stored = vault_.storedIdentity();
                CredentialSummary summary{provisioning_->identity, stored.has_value(),
                    stored && sameIdentity(*stored, provisioning_->identity)};
                if (!encodeCredentialSummary(summary, response.payload)) fail("credential summary encoding failed");
            } else if (request.operation == Operation::status) {
                if (!client.admin || console.locked || !request.payload.value.empty()) return response;
                if (!refreshManagementSnapshot(console)) return response;
                const auto stored = vault_.storedIdentity();
                StatusPayload status{{snapshot_->identity, stored.has_value(),
                    stored && sameIdentity(*stored, snapshot_->identity)}, snapshot_->nonce};
                if (!encodeStatus(status, response.payload)) fail("saved credential status encoding failed");
            } else if (request.operation == Operation::setCredential ||
                       request.operation == Operation::updateCredential) {
                if (!client.admin || console.locked || !freshSnapshot(console) ||
                    request.payload.value.size() < kNonceSize + sizeof(std::uint32_t)) return response;
                if (std::memcmp(request.payload.value.data(), snapshot_->nonce.data(), kNonceSize) != 0) {
                    return response;
                }
                std::uint32_t passwordBytes = 0;
                std::memcpy(&passwordBytes, request.payload.value.data() + kNonceSize, sizeof(passwordBytes));
                if (passwordBytes == 0 || passwordBytes > kMaxPasswordChars * sizeof(wchar_t) || passwordBytes % sizeof(wchar_t) != 0 ||
                    request.payload.value.size() != kNonceSize + sizeof(passwordBytes) + passwordBytes) {
                    return response;
                }
                vault_.save(snapshot_->identity,
                    request.payload.value.data() + kNonceSize + sizeof(passwordBytes),
                    passwordBytes, request.operation == Operation::updateCredential);
                unlockHistory_.cancelPending();
                unlockProcess_ = Handle{};
                ++gConnectionGeneration;
                wake_->notify();
                grant_.reset();
                rejectTask(AuthenticationFailure::bindingChanged);
            } else if (request.operation == Operation::clearCredential) {
                if (!client.admin || console.locked || !request.payload.value.empty()) return response;
                vault_.clear();
                clearUnlockHistory();
                ++gConnectionGeneration;
                wake_->notify();
                grant_.reset();
                rejectTask(AuthenticationFailure::bindingChanged);
            } else if (request.operation == Operation::clearForRemoval) {
                if (!client.admin || console.locked || !request.payload.value.empty()) return response;
                vault_.clear();
                clearUnlockHistory();
                grant_.reset();
                snapshot_.reset();
                provisioning_.reset();
                rejectTask(AuthenticationFailure::bindingChanged);
                removing_ = true;
                ++gConnectionGeneration;
                wake_->notify();
            } else if (request.operation == Operation::claimCredential) {
                if (!client.logonUi || !console.locked || !grant_ || !grant_->autoSubmitOffered ||
                    grant_->session != console.session || GetTickCount64() >= grant_->expiresAt ||
                    grant_->consoleGeneration != gConsoleGeneration.load()) return response;
                Identity identity;
                if (request.payload.value.size() <= kNonceSize ||
                    !decodeIdentity(request.payload.value.data(),
                        request.payload.value.size() - kNonceSize, identity) ||
                    std::memcmp(request.payload.value.data() +
                        request.payload.value.size() - kNonceSize,
                        grant_->nonce.data(), kNonceSize) != 0 ||
                    identity.sid != console.sid || !sameIdentity(identity, grant_->identity)) return response;
                if (!captureIdentity(console, identity) || !currentGrant(console, identity) ||
                    snapshot_->nonce != grant_->nonce) return response;
                ULONG currentPipePid = 0;
                if (!GetNamedPipeClientProcessId(pipe, &currentPipePid) ||
                    currentPipePid != client.pid ||
                    WaitForSingleObject(client.process.value, 0) != WAIT_TIMEOUT ||
                    grant_->consoleGeneration != gConsoleGeneration.load() ||
                    !bindingMatches()) return response;
                const auto latest = currentConsole();
                const bool contextMatches = sameIdentity(consoleIdentity(latest), identity) && latest.locked &&
                    latest.session == console.session && latest.sid == console.sid &&
                    latest.logonId.LowPart == task_->logonId.LowPart && latest.logonId.HighPart == task_->logonId.HighPart &&
                    grant_->consoleGeneration == gConsoleGeneration.load() && !task_->cancelled &&
                    task_->change.expected == bindingSummary() &&
                    (!task_->automaticLidEpoch || gAutomaticUnlock.acceptsLidEpoch(*task_->automaticLidEpoch, automaticUnlockEnabled()));
                const auto evidence = unlock_windows::system_ble::presenceEvidence(*task_->connection, *task_->sampler);
                const auto claimedNonce = grant_->nonce;
                UnlockContext context{identity, console.session, console.logonId, task_->change.candidate,
                    gUnlockHistoryGeneration.load(), task_->identityGeneration};
                if (!grant_->authorization.consume(contextMatches, evidence, task_->started,
                    GetTickCount64(), grant_->expiresAt, task_->change.candidate.threshold)) {
                    rejectTask(AuthenticationFailure::evidenceExpired);
                    return response;
                }
                grant_.reset();
                if (!authenticationStatus_.requestId.empty()) {
                    authenticationStatus_.stage = AuthenticationStage::consumed;
                    authenticationStatus_.failure = AuthenticationFailure::none;
                    logAuthentication();
                }
                task_->cancelled = true;
                wake_->notify();
                response.payload = vault_.release(identity);
                unlockProcess_ = std::move(client.process);
                unlockHistory_.beginClaim(std::move(context), claimedNonce, client.pid, evidence.proximity.rssi);
            } else {
                response.result = Result::invalidRequest;
                return response;
            }
            response.result = Result::success;
        } catch (...) {
            const auto message = winrt::to_message();
            OutputDebugStringW(message.c_str());
            response.result = Result::internalError;
            response.payload.clear();
            if (request.operation == Operation::beginBinding || request.operation == Operation::saveThreshold ||
                request.operation == Operation::removeBinding || request.operation == Operation::bindingStatus ||
                request.operation == Operation::bindingTaskStatus) setText(response.payload, winrt::to_string(message));
        }
        return response;
    }

private:
    Result beginVerification(const Console& console, const Identity& identity, bool automatic, SensitiveBytes& message) {
        if (automatic && !gAutomaticUnlock.eligible(automaticUnlockEnabled(), console.locked))
            return Result::rejected;
        std::wstring targetSid;
        const auto original = bindingSummary();
        if (FAILED(unlock::components::readSetupTargetSid(targetSid))) return Result::rejected;
        const auto stored = vault_.storedIdentity();
        if (identity.sid != targetSid ||
            (original.state == unlock_windows::system_ble::BindingState::bound &&
                original.record.accountSid != identity.sid) ||
            (stored && !sameIdentity(*stored, identity))) {
            setText(message, "Configured for another account. Sign in with your PIN or password.");
            return Result::rejected;
        }
        if (!stored && original.state != unlock_windows::system_ble::BindingState::bound) {
            setText(message, "Setup incomplete. Sign in with your PIN or password, then complete setup in the app.");
            return Result::rejected;
        }
        if (!stored) {
            setText(message, "No saved password. Sign in with your PIN or password, then save your password in the app.");
            return Result::rejected;
        }
        if (original.state != unlock_windows::system_ble::BindingState::bound) {
            setText(message, "No iPhone bound. Sign in with your PIN or password, then bind your iPhone in the app.");
            return Result::rejected;
        }
        if (task_) {
            setText(message, "Bluetooth verification is still finishing. Try again.");
            return Result::busy;
        }
        // Consume before BLE starts; failure never loops or extends the deadline.
        // Manual verification also consumes this screen activation to avoid
        // an automatic retry after an explicit Unlock attempt.
        const auto lidEpoch = automatic ? std::optional{gAutomaticUnlock.lidEpoch()} : std::nullopt;
        if (!gAutomaticUnlock.consume(automatic, automaticUnlockEnabled(), console.locked)) return Result::rejected;
        if (automatic) credentialWake_.prepare(console.session);
        queueTask(identity, console, {original, original.record}, false, lidEpoch);
        return Result::success;
    }

    bool currentGrant(const Console& console, const Identity& identity) const {
        return grant_ && grant_->session == console.session && sameIdentity(grant_->identity, identity) &&
            grant_->consoleGeneration == gConsoleGeneration.load() && GetTickCount64() < grant_->expiresAt;
    }

    bool captureIdentity(const Console& console, const Identity& identity) {
        std::wstring targetSid;
        if (FAILED(unlock::components::readSetupTargetSid(targetSid)) || identity.sid != targetSid)
            return false;
        provisioning_ = ProvisioningIdentity{identity, console.session, gIdentityGeneration.load(), console.logonId};
        const ULONGLONG now = GetTickCount64();
        if (currentGrant(console, identity)) {
            snapshot_ = Snapshot{identity, console.session, now + kSnapshotLifetimeMs, grant_->nonce};
        } else if (snapshot_ && snapshot_->session == console.session &&
                   sameIdentity(snapshot_->identity, identity) && now < snapshot_->expiresAt) {
            snapshot_->expiresAt = now + kSnapshotLifetimeMs;
        } else {
            snapshot_ = Snapshot{identity, console.session, now + kSnapshotLifetimeMs, {}};
            if (BCryptGenRandom(nullptr, snapshot_->nonce.data(), kNonceSize, BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
                snapshot_.reset();
                fail("saved credential snapshot RNG failed");
            }
            grant_.reset();
        }
        return true;
    }

    void clearUnlockHistory() {
        unlockHistory_.clear();
        unlockProcess_ = Handle{};
    }

    void refreshUnlockHistory(const Console& console, const BindingSummary& binding,
                             const std::optional<Identity>& stored) {
        if (!stored || stored->sid != console.sid || binding.state != unlock_windows::system_ble::BindingState::bound) {
            clearUnlockHistory();
            return;
        }
        unlockHistory_.refreshContext({*stored, console.session, console.logonId, binding.record,
            gUnlockHistoryGeneration.load(), gIdentityGeneration.load()});
        if (unlockHistory_.pending()) {
            const auto processState = WaitForSingleObject(unlockProcess_.value, 0);
            if (processState == WAIT_FAILED) fail("pending unlock process wait failed");
            if (processState != WAIT_TIMEOUT) {
                unlockHistory_.cancelPending();
                unlockProcess_ = Handle{};
            }
        } else unlockProcess_ = Handle{};
    }

    Handle openCancellation(const std::wstring& name) {
        if (!name.starts_with(kBindingCancelPrefix)) fail("Binding cancellation event required");
        Handle event(OpenEventW(SYNCHRONIZE, FALSE, name.c_str()));
        if (!event.value || WaitForSingleObject(event.value, 0) != WAIT_TIMEOUT)
            fail("Binding cancelled or cancellation event inaccessible");
        return event;
    }
    void logAuthentication() const {
        const auto now = GetTickCount64();
        const auto remaining = authenticationStatus_.deadline > now ? authenticationStatus_.deadline - now : 0;
        const std::wstring text = L"[SavedCredential] authentication stage=" +
            std::to_wstring(static_cast<unsigned>(authenticationStatus_.stage)) + L" reason=" +
            std::to_wstring(static_cast<unsigned>(authenticationStatus_.failure)) + L" remainingMs=" +
            std::to_wstring(remaining) + L" consoleSession=" + std::to_wstring(gObservedConsoleSession.load()) + L"\n";
        OutputDebugStringW(text.c_str());
    }

    BindingSummary bindingSummary() const {
        BindingSummary summary;
        auto record = enrollmentStore_.load();
        if (record) { summary.state = unlock_windows::system_ble::BindingState::bound; summary.record = std::move(*record); }
        return summary;
    }

    bool bindingMatches() const {
        return task_ && !task_->binding && !task_->cancelled && task_->change.expected == bindingSummary() &&
            task_->connection && task_->sampler && unlockFailure() == AuthenticationFailure::none;
    }

    AuthenticationFailure unlockFailure() const {
        if (task_->automaticLidEpoch && !gAutomaticUnlock.acceptsLidEpoch(*task_->automaticLidEpoch, automaticUnlockEnabled()))
            return AuthenticationFailure::cancelled;
        return unlock_windows::system_ble::presenceFailure(
            unlock_windows::system_ble::presenceEvidence(*task_->connection, *task_->sampler),
            task_->started, GetTickCount64(), task_->deadline, task_->change.candidate.threshold);
    }

    void appendDiagnostic(const std::string& message) {
        const auto line = "tickMs=" + std::to_string(GetTickCount64()) + " " + message + "\n";
        if (line.size() > kMaxPacket) fail("Service diagnostic entry exceeds IPC limit");
        if (diagnostic_.size() + line.size() > kMaxPacket) {
            diagnostic_.erase(0, diagnostic_.find('\n', diagnostic_.size() + line.size() - kMaxPacket - 1) + 1);
        }
        diagnostic_ += line;
        OutputDebugStringA(line.c_str());
    }

    void rejectTask(AuthenticationFailure reason, const std::string& detail = {}) {
        grant_.reset();
        if (!task_) return;
        task_->cancelled = true;
        wake_->notify();
        auto& status = task_->binding ? managementStatus_ : authenticationStatus_;
        if (status.stage == AuthenticationStage::consumed || status.stage == AuthenticationStage::completed) return;
        status.stage = AuthenticationStage::failed;
        status.failure = reason;
        diagnosticSid_ = task_->identity.sid;
        appendDiagnostic(std::string(task_->binding ? "binding" : "authentication") + " request=" + status.requestId +
            " failure=" + std::to_string(static_cast<unsigned>(reason)) + ": " +
            (detail.empty() ? winrt::to_string(authenticationStatusText(status)) : detail));
        if (!task_->binding) {
            logAuthentication();
            credentialWake_.signal(task_->session);
        }
    }

    void expireRequest(const Console& console) {
        if (!task_ || task_->cancelled) return;
        if (task_->automaticLidEpoch && !gAutomaticUnlock.acceptsLidEpoch(*task_->automaticLidEpoch, automaticUnlockEnabled())) {
            rejectTask(AuthenticationFailure::cancelled, "Automatic verification disabled or invalidated by lid closure");
            return;
        }
        if (task_->cancelEvent.value && WaitForSingleObject(task_->cancelEvent.value, 0) != WAIT_TIMEOUT) {
            rejectTask(AuthenticationFailure::cancelled);
            return;
        }
        auto reason = authenticationExpiry(GetTickCount64(), task_->deadline,
            console.session == task_->session && console.sid == task_->identity.sid &&
            console.logonId.LowPart == task_->logonId.LowPart && console.logonId.HighPart == task_->logonId.HighPart &&
            gConsoleGeneration.load() == task_->consoleGeneration && gIdentityGeneration.load() == task_->identityGeneration,
            task_->binding ? !console.locked : console.locked);
        if (reason == AuthenticationFailure::none && task_->change.expected != bindingSummary())
            reason = AuthenticationFailure::bindingChanged;
        if (reason == AuthenticationFailure::none && grant_ && task_->connection)
            reason = unlockFailure();
        if (reason != AuthenticationFailure::none) rejectTask(reason);
    }

    void queueTask(const Identity& identity, const Console& console, BindingChange change, bool binding,
        std::optional<unsigned> automaticLidEpoch) {
        auto task = std::make_shared<BleTask>();
        task->automaticLidEpoch = automaticLidEpoch;
        if (binding) {
            task->cancelEvent = openCancellation(change.cancelEvent);
        }
        task->identity = identity;
        task->session = console.session;
        task->consoleGeneration = gConsoleGeneration.load();
        task->identityGeneration = gIdentityGeneration.load();
        task->logonId = console.logonId;
        task->started = GetTickCount64();
        GUID id{};
        winrt::check_hresult(CoCreateGuid(&id));
        auto text = winrt::to_string(winrt::to_hstring(winrt::guid{id}));
        if (text.size() == 38) text = text.substr(1, 36);
        std::transform(text.begin(), text.end(), text.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
        task->requestId = std::move(text);
        task->deadline = task->started + unlock_windows::system_ble::kOperationLifetimeMs;
        task->change = std::move(change);
        task->binding = binding;
        diagnosticSid_ = identity.sid;
        diagnostic_.clear();
        appendDiagnostic(std::string(binding ? "binding" : "authentication") + " request=" + task->requestId +
            " BEGIN deadlineMs=" + std::to_string(task->deadline));
        auto& status = binding ? managementStatus_ : authenticationStatus_;
        status = {task->requestId, AuthenticationStage::verifying, AuthenticationFailure::none, task->deadline};
        if (!binding) authenticationIdentity_ = identity;
        task_ = std::move(task);
        grant_.reset();
        unlockHistory_.cancelPending();
        unlockProcess_ = Handle{};
        wake_->notify();
        // The manual UI thread has started verification; its independent
        // approval watcher might still be on an idle timer.
        if (!binding && !automaticLidEpoch) credentialWake_.signal(console.session);
    }

    void workerMain() noexcept {
        try {
            winrt::init_apartment(winrt::apartment_type::multi_threaded);
            struct Apartment final { ~Apartment() { winrt::uninit_apartment(); } } apartment;
            std::shared_ptr<unlock_windows::system_ble::Session> retained;
            std::shared_ptr<unlock_windows::system_ble::RssiSampler> retainedSampler;
            std::optional<unlock_windows::system_ble::BindingRecord> retainedBinding;
            std::optional<Console> retainedConsole;
            ULONGLONG retainedGeneration = 0;
            std::optional<unlock_windows::system_ble::ConnectionTarget> reconnectHint;
            const auto samePhone = [&](const unlock_windows::system_ble::BindingRecord& binding, DWORD session,
                                       const std::wstring& sid, LUID logon) {
                return retainedBinding && *retainedBinding == binding && retainedConsole &&
                    retainedConsole->session == session && retainedConsole->sid == sid &&
                    retainedConsole->logonId.LowPart == logon.LowPart && retainedConsole->logonId.HighPart == logon.HighPart;
            };
            unlock_windows::system_ble::PreparationState preparation;
            std::string backgroundError;
            const auto closeConnection = [&](bool keepRadio = false) {
                // Carry only a scan filter across transport teardown. No signal
                // value, timestamp, Windows object or authorization survives.
                if (!keepRadio) reconnectHint.reset();
                else if (retained) {
                    reconnectHint.reset();
                    if (retained->healthy()) {
                        try {
                            auto radio = retained->target();
                            radio.revision = 0;
                            if (radio.address) reconnectHint = std::move(radio);
                        } catch (...) {
                            OutputDebugStringW(L"BLE reconnect filter unavailable; use normal connection setup\n");
                        }
                    }
                }
                if (retainedSampler) {
                    try { retainedSampler->stop(); }
                    catch (...) { OutputDebugStringW(L"RSSI background watcher cleanup failed\n"); }
                    retainedSampler.reset();
                }
                if (retained) {
                    retained->close();
                    retained.reset();
                }
            };
            const auto report = [this](const std::string& message) {
                std::lock_guard lock(mutex_);
                appendDiagnostic(task_ ? std::string(task_->binding ? "binding" : "authentication") +
                    " request=" + task_->requestId + " " + message : "BLE connection " + message);
            };
            for (;;) {
                const auto observed = wake_->generation();
                std::shared_ptr<BleTask> task;
                bool stopping;
                {
                    std::lock_guard lock(mutex_);
                    task = task_;
                    stopping = stopping_;
                }
                if (gStopping || stopping) {
                    closeConnection();
                    return;
                }

                if (!task) {
                    std::optional<unlock_windows::system_ble::BindingRecord> desired;
                    std::optional<Console> console;
                    const auto generation = gConnectionGeneration.load();
                    try {
                        {
                            std::unique_lock lock(mutex_);
                            // Foreground verification can arrive between the two snapshots.
                            if (task_ || stopping_ || gStopping) continue;
                            if (!removing_ && !gSuspended) {
                                const auto binding = bindingSummary();
                                const auto stored = vault_.storedIdentity();
                                if (binding.state == unlock_windows::system_ble::BindingState::bound && stored) {
                                    const auto consoleGeneration = gConsoleGeneration.load();
                                    console = currentConsole();
                                    gObservedConsoleSession = console->session;
                                    refreshUnlockHistory(*console, binding, stored);
                                    std::wstring targetSid;
                                    winrt::check_hresult(unlock::components::readSetupTargetSid(targetSid));
                                    if (console->sid == targetSid && binding.record.accountSid == targetSid && stored->sid == targetSid) {
                                        // Windows account enumeration can block. It only needs local
                                        // copies; let LogonUI queue work while maintenance is in flight.
                                        lock.unlock();
                                        if (!sameIdentity(*stored, consoleIdentity(*console)))
                                            fail("BLE connection target online identity differs from saved identity");
                                        lock.lock();
                                        if (task_ || stopping_ || gStopping || removing_ || gSuspended ||
                                            generation != gConnectionGeneration.load() ||
                                            consoleGeneration != gConsoleGeneration.load()) continue;
                                        desired = binding.record;
                                        // Recover a missed WTS lock without creating a new wake ticket.
                                        if (console->locked && gAutomaticUnlock.observe(AutomaticUnlockEvent::lock) &&
                                            automaticUnlockEnabled()) credentialWake_.signal(console->session);
                                    }
                                }
                            }
                        }
                        const bool same = desired && console &&
                            samePhone(*desired, console->session, console->sid, console->logonId);
                        if (!same || retainedGeneration != generation) {
                            const bool asleep = !desired && gSuspended;
                            closeConnection(asleep || same);
                            if (!asleep) {
                                retainedBinding = desired;
                                retainedConsole = console;
                            }
                            retainedGeneration = generation;
                            preparation.reset();
                            backgroundError.clear();
                        }
                        if (desired && !retained && !preparation.failed()) {
                            retained = std::make_shared<unlock_windows::system_ble::Session>(desired->bleId, report, wake_);
                            { std::lock_guard lock(mutex_); diagnosticSid_ = desired->accountSid; }
                            report("Maintain selected phone after native sign-in; no authorization created");
                        }
                        if (retained && preparation.ready(retained->healthy(), retained->revision())) {
                            try {
                                retained->prepare(GetTickCount64(), [this, generation] {
                                    std::lock_guard lock(mutex_);
                                    return !stopping_ && !gStopping && !gSuspended && !task_ &&
                                        generation == gConnectionGeneration.load();
                                });
                            } catch (const unlock_windows::system_ble::VerificationError& error) {
                                if (error.reason != AuthenticationFailure::cancelled) {
                                    preparation.fail(retained->revision());
                                    report(std::string("Preparation failed; next explicit request may prepare again: ") + error.what());
                                }
                            } catch (...) {
                                preparation.fail(retained->revision());
                                report("Preparation failed: " + winrt::to_string(winrt::to_message()));
                            }
                        }
                        if (retained && !retained->healthy()) {
                            closeConnection();
                            preparation.fail();
                        }
                        // If the request interrupted preparation, let it arm the
                        // watcher itself so the first callback is not discarded.
                        {
                            std::lock_guard lock(mutex_);
                            if (task_ || stopping_ || gStopping) continue;
                        }
                        // Scan only while the configured Windows session is
                        // locked. This warms the OS watcher before the user
                        // requests unlock without scanning throughout normal use.
                        if ((!console || !console->locked) && retainedSampler) {
                            try { retainedSampler->stop(); }
                            catch (...) { OutputDebugStringW(L"RSSI background watcher stop after unlock failed\n"); }
                            retainedSampler.reset();
                        }
                        // Background advertisements never become authentication
                        // evidence; each request arms a fresh timestamp boundary.
                        if (retained && console && console->locked && !gSuspended &&
                            (!retainedSampler || !retainedSampler->healthy()) &&
                            preparation.ready(retained->healthy(), retained->revision())) {
                            try {
                                if (retainedSampler) retainedSampler->stop();
                                retainedSampler = std::make_shared<unlock_windows::system_ble::RssiSampler>(report);
                                retainedSampler->startBackground(retained->target());
                            } catch (...) {
                                const auto error = winrt::to_string(winrt::to_message());
                                if (retainedSampler) {
                                    try { retainedSampler->stop(); } catch (...) {}
                                    retainedSampler.reset();
                                }
                                if (error != backgroundError) {
                                    report("RSSI background watcher unavailable; request will start a one-shot watcher: " + error);
                                    backgroundError = error;
                                }
                            }
                        }
                    } catch (...) {
                        const auto error = winrt::to_string(winrt::to_message());
                        closeConnection();
                        preparation.fail();
                        if (error != backgroundError) { report("Preparation unavailable: " + error); backgroundError = error; }
                    }
                    // Recheck immediately on connection/service changes, even during preparation.
                    wake_->wait(observed, std::chrono::seconds(1));
                    continue;
                }
                std::shared_ptr<unlock_windows::system_ble::Session> connection;
                std::shared_ptr<unlock_windows::system_ble::RssiSampler> sampler;
                try {
                    const bool same = samePhone(task->change.candidate, task->session, task->identity.sid, task->logonId);
                    if (preparation.failed() || !same || retainedGeneration != gConnectionGeneration.load())
                        closeConnection(same && !preparation.failed() && !task->binding);
                    if (task->binding) reconnectHint.reset();
                    preparation.reset();
                    backgroundError.clear();
                    if (!retained) {
                        retainedBinding = task->change.candidate;
                        retainedConsole = Console{task->session, task->identity.sid, !task->binding, task->logonId};
                        retainedGeneration = gConnectionGeneration.load();
                        retained = std::make_shared<unlock_windows::system_ble::Session>(retainedBinding->bleId, report, wake_);
                    }
                    connection = retained;
                    const auto connectionGeneration = retainedGeneration;
                    connection->beginRequest(task->started, [task, connectionGeneration] {
                        return !task->cancelled && !gStopping && !gSuspended &&
                            (!task->automaticLidEpoch || gAutomaticUnlock.acceptsLidEpoch(*task->automaticLidEpoch, automaticUnlockEnabled())) &&
                            connectionGeneration == gConnectionGeneration.load() &&
                            (!task->cancelEvent.value || WaitForSingleObject(task->cancelEvent.value, 0) == WAIT_TIMEOUT) &&
                            task->consoleGeneration == gConsoleGeneration.load() &&
                            task->identityGeneration == gIdentityGeneration.load();
                    });
                    if (task->binding) {
                        connection->connect();
                        connection->verifyCommunication();
                    }
                    else {
                        if (!retainedSampler || !retainedSampler->healthy()) {
                            if (retainedSampler) {
                                try { retainedSampler->stop(); }
                                catch (...) { OutputDebugStringW(L"Unhealthy RSSI watcher cleanup failed\n"); }
                                retainedSampler.reset();
                            }
                            retainedSampler = std::make_shared<unlock_windows::system_ble::RssiSampler>(report);
                        }
                        sampler = retainedSampler;
                        unlock_windows::system_ble::verifyUnlockPresence(*connection, *sampler,
                            task->started, task->deadline, task->change.candidate.threshold, report, /*sampleDuringConnect=*/true,
                            std::exchange(reconnectHint, std::nullopt));
                    }
                    {
                        std::lock_guard lock(mutex_);
                        const auto console = currentConsole();
                        expireRequest(console);
                        if (task->cancelled) throw unlock_windows::system_ble::VerificationError(AuthenticationFailure::cancelled, "Task invalidated");
                        const auto stored = vault_.storedIdentity();
                        if (!stored || !sameIdentity(*stored, task->identity) || !sameIdentity(consoleIdentity(console), task->identity))
                            throw unlock_windows::system_ble::VerificationError(AuthenticationFailure::sessionChanged, "Full account identity changed");
                        task->connection = connection;
                        task->sampler = sampler;
                        if (task->binding) {
                            enrollmentStore_.save(task->change.candidate, [&] {
                                const auto latest = currentConsole();
                                expireRequest(latest);
                                if (task->cancelled || connection->evidence().failure != AuthenticationFailure::none ||
                                    !verifiedManagementIdentity(latest) || !sameIdentity(provisioning_->identity, task->identity))
                                    fail("Binding invalidated before atomic commit");
                            });
                            clearUnlockHistory();
                            managementStatus_.stage = AuthenticationStage::completed;
                            appendDiagnostic("binding request=" + task->requestId + " COMPLETED binding saved");
                            task->cancelled = true;
                        } else {
                            const auto proof = connection->evidence();
                            const auto failure = unlockFailure();
                            if (failure != AuthenticationFailure::none)
                                throw unlock_windows::system_ble::VerificationError(failure, "Evidence expired before approval");
                            std::array<std::uint8_t, kNonceSize> nonce{};
                            if (BCryptGenRandom(nullptr, nonce.data(), kNonceSize, BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
                                fail("BLE grant nonce RNG failed");
                            const auto expires = (std::min)(task->deadline, proof.communicationAt + unlock_windows::system_ble::kEvidenceLifetimeMs);
                            grant_ = Grant{task->identity, task->session, expires, nonce, task->consoleGeneration};
                            authenticationStatus_.stage = AuthenticationStage::approved;
                            logAuthentication();
                            credentialWake_.signal(task->session);
                        }
                    }
                    while (!task->cancelled && !gStopping) {
                        // Approval just validated this context. Let the offer
                        // and claim IPC run before the next periodic refresh.
                        // Both IPC paths still run expireRequest synchronously.
                        const auto beforeWait = wake_->generation();
                        if (task->cancelled || gStopping) break;
                        wake_->wait(beforeWait);
                        if (task->cancelled || gStopping) break;
                        connection->refresh();
                        sampler->updateTarget(connection->target());
                        std::lock_guard lock(mutex_);
                        // With a published grant this includes unlockFailure().
                        expireRequest(currentConsole());
                        if (!task->cancelled && !grant_) rejectTask(AuthenticationFailure::cancelled);
                    }
                } catch (const unlock_windows::system_ble::VerificationError& error) {
                    OutputDebugStringA(error.what());
                    if (error.reason == AuthenticationFailure::associationInvalid || error.reason == AuthenticationFailure::bondRejected ||
                        error.reason == AuthenticationFailure::internalError) preparation.fail();
                    std::lock_guard lock(mutex_);
                    if (sampler) appendDiagnostic(sampler->diagnostics());
                    if (!task->cancelled) rejectTask(error.reason, error.what());
                } catch (...) {
                    const auto error = winrt::to_message();
                    OutputDebugStringW(error.c_str());
                    preparation.fail();
                    std::lock_guard lock(mutex_);
                    if (sampler) appendDiagnostic(sampler->diagnostics());
                    if (!task->cancelled) rejectTask(task->binding ? AuthenticationFailure::storageFailed : AuthenticationFailure::internalError, winrt::to_string(error));
                }
                if (sampler) {
                    try {
                        sampler->endRequest();
                        if (!sampler->healthy()) {
                            sampler->stop();
                            if (retainedSampler == sampler) retainedSampler.reset();
                        }
                        std::lock_guard lock(mutex_);
                        task->sampler.reset();
                    } catch (...) {
                        const auto error = winrt::to_string(winrt::to_message());
                        std::lock_guard lock(mutex_);
                        appendDiagnostic("RSSI request cleanup failed: " + error);
                        rejectTask(AuthenticationFailure::rssiUnavailable, error);
                        if (retainedSampler == sampler) retainedSampler.reset();
                        task->sampler.reset();
                    }
                }
                if (connection) {
                    try { connection->endRequest(); }
                    catch (...) {
                        const auto error = winrt::to_string(winrt::to_message());
                        {
                            std::lock_guard lock(mutex_);
                            appendDiagnostic("BLE request cleanup failed: " + error);
                            if ((!task->binding || managementStatus_.stage != AuthenticationStage::completed) &&
                                (task->binding ? managementStatus_ : authenticationStatus_).stage != AuthenticationStage::failed)
                                rejectTask(AuthenticationFailure::protectedOperationFailed, error);
                        }
                        closeConnection();
                    }
                    if (retained && (preparation.failed() || !retained->healthy())) {
                        closeConnection();
                        preparation.fail();
                    }
                }
                {
                    std::lock_guard lock(mutex_);
                    task->connection.reset();
                    task_.reset();
                    // A new wake can arrive while the previous BLE operation drains.
                    // Repoll immediately once the worker can accept the new ticket.
                    if (gAutomaticUnlock.eligible(automaticUnlockEnabled(), true))
                        credentialWake_.signal(gObservedConsoleSession.load());
                }
            }
        } catch (...) {
            OutputDebugStringW(winrt::to_message().c_str());
            gPipeFailed = true;
            gStopping = true;
            stopPipe();
        }
    }
    bool verifiedManagementIdentity(const Console& console) {
        std::wstring targetSid;
        if (console.locked || FAILED(unlock::components::readSetupTargetSid(targetSid)) || targetSid != console.sid)
            return false;
        const auto generation = gIdentityGeneration.load();
        auto identity = consoleIdentity(console);
        const auto current = currentConsole();
        if (current.locked || current.session != console.session || current.sid != console.sid ||
            current.logonId.LowPart != console.logonId.LowPart || current.logonId.HighPart != console.logonId.HighPart ||
            generation != gIdentityGeneration.load()) return false;
        if (!provisioning_ || !sameIdentity(provisioning_->identity, identity)) snapshot_.reset();
        provisioning_ = ProvisioningIdentity{std::move(identity), console.session, generation, console.logonId};
        return true;
    }

    bool refreshManagementSnapshot(const Console& console) {
        if (!verifiedManagementIdentity(console)) return false;
        provisioning_->logonId = console.logonId;
        if (!freshSnapshot(console) || !sameIdentity(snapshot_->identity, provisioning_->identity)) {
            Snapshot snapshot{provisioning_->identity, console.session, GetTickCount64() + kSnapshotLifetimeMs, {}};
            if (BCryptGenRandom(nullptr, snapshot.nonce.data(), kNonceSize, BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
                fail("saved credential management snapshot RNG failed");
            snapshot_ = std::move(snapshot);
        }
        return freshSnapshot(console);
    }

    bool freshSnapshot(const Console& console) const {
        return snapshot_ && provisioning_ && provisioning_->logonId &&
            provisioning_->session == console.session && provisioning_->generation == gIdentityGeneration.load() &&
            provisioning_->logonId->LowPart == console.logonId.LowPart &&
            provisioning_->logonId->HighPart == console.logonId.HighPart &&
            sameIdentity(snapshot_->identity, provisioning_->identity) && snapshot_->session == console.session &&
            snapshot_->identity.sid == console.sid && GetTickCount64() < snapshot_->expiresAt;
    }

    Vault vault_;
    unlock_windows::system_ble::EnrollmentStore enrollmentStore_;
    std::optional<Snapshot> snapshot_;
    std::optional<ProvisioningIdentity> provisioning_;
    std::optional<Grant> grant_;
    LastUnlockHistory unlockHistory_;
    Handle unlockProcess_;
    std::shared_ptr<BleTask> task_;
    AuthenticationStatus managementStatus_;
    std::string diagnostic_;
    std::wstring diagnosticSid_;
    std::optional<Identity> authenticationIdentity_;
    AuthenticationStatus authenticationStatus_;
    std::mutex mutex_;
    bool removing_ = false;
    bool stopping_ = false;
    using WorkerWake = unlock_windows::system_ble::detail::ChangeNotification;
    const std::shared_ptr<WorkerWake> wake_ = std::make_shared<WorkerWake>();
    CredentialWakeSignal credentialWake_;
    std::thread worker_;
};

void reportServiceState(const DWORD state, const DWORD error = NO_ERROR) {
    gStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    gStatus.dwCurrentState = state;
    gStatus.dwControlsAccepted = state == SERVICE_RUNNING
        ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SESSIONCHANGE | SERVICE_ACCEPT_POWEREVENT : 0;
    gStatus.dwWin32ExitCode = error;
    gStatus.dwWaitHint = state == SERVICE_STOP_PENDING ? 5000 : 0;
    SetServiceStatus(gStatusHandle, &gStatus);
}

void stopPipe() {
    if (!SetEvent(gPipeStopEvent)) {
        gPipeFailed = true;
        const auto message = L"saved credential pipe stop event failed; win32=" + std::to_wstring(GetLastError());
        OutputDebugStringW(message.c_str());
    }
}

DWORD WINAPI serviceControl(const DWORD control, const DWORD eventType, void* eventData, void*) {
    if (control == SERVICE_CONTROL_STOP) {
        gStopping = true;
        reportServiceState(SERVICE_STOP_PENDING);
        stopPipe();

        return NO_ERROR;
    }
    if (control == SERVICE_CONTROL_POWEREVENT) {
        if (eventType == PBT_POWERSETTINGCHANGE) {
            const auto* setting = static_cast<const POWERBROADCAST_SETTING*>(eventData);
            if (setting && IsEqualGUID(setting->PowerSetting, GUID_LIDSWITCH_STATE_CHANGE) &&
                setting->DataLength == sizeof(DWORD)) {
                DWORD lid = 0;
                std::memcpy(&lid, setting->Data, sizeof(lid));
                if (lid == 0) gAutomaticUnlock.observe(AutomaticUnlockEvent::lidClosed);
                else if (lid == 1) gAutomaticUnlock.observe(AutomaticUnlockEvent::lidOpened);
                else {
                    gAutomaticUnlock.observe(AutomaticUnlockEvent::lidClosed);
                    OutputDebugStringW(L"[SavedCredential] invalid lid state; automatic unlock blocked\n");
                }
                {
                    std::lock_guard lock(gHandlerMutex);
                    if (gHandler) gHandler->notifyStateChange();
                }
                return NO_ERROR;
            }
            if (setting != nullptr &&
                IsEqualGUID(setting->PowerSetting, GUID_CONSOLE_DISPLAY_STATE) &&
                setting->DataLength == sizeof(DWORD)) {
                DWORD state = 0;
                std::memcpy(&state, setting->Data, sizeof(state));
                if (state == PowerMonitorOff) {
                    gAutomaticUnlock.observe(AutomaticUnlockEvent::displayOff);
                } else if (state == PowerMonitorOn) {
                    gAutomaticUnlock.observe(AutomaticUnlockEvent::displayOn);
                }
            }
            {
                std::lock_guard lock(gHandlerMutex);
                if (gHandler) gHandler->notifyStateChange();
            }
            return NO_ERROR;
        }
        if (eventType == PBT_APMSUSPEND) {
            ++gConsoleGeneration;
            gSuspended = true;
            gAutomaticUnlock.observe(AutomaticUnlockEvent::suspend);
            ++gConnectionGeneration;
        } else if (eventType == PBT_APMRESUMEAUTOMATIC || eventType == PBT_APMRESUMESUSPEND ||
                   eventType == PBT_APMRESUMECRITICAL) {
            // Background resume alone cannot arm an attempt. User resume after
            // observed sleep also works when display/lock notifications arrive late.
            // Windows may report background resume, display-on and then user
            // resume. The latter must not cancel verification already started
            // by display-on or invalidate the Bluetooth connection again.
            if (gSuspended.exchange(false)) {
                ++gConsoleGeneration;
                ++gConnectionGeneration;
            }
            gAutomaticUnlock.observe(eventType == PBT_APMRESUMESUSPEND
                ? AutomaticUnlockEvent::userResume : AutomaticUnlockEvent::backgroundResume);
        }
        {
            std::lock_guard lock(gHandlerMutex);
            if (gHandler) gHandler->notifyStateChange();
        }
        return NO_ERROR;
    }
    if (control == SERVICE_CONTROL_SESSIONCHANGE) {
        const auto* notification = static_cast<const WTSSESSION_NOTIFICATION*>(eventData);
        if (notification != nullptr && isObservedConsoleEvent(notification->dwSessionId, gObservedConsoleSession.load()) &&
            (eventType == WTS_SESSION_LOCK || eventType == WTS_SESSION_UNLOCK || eventType == WTS_SESSION_LOGON || eventType == WTS_SESSION_LOGOFF ||
            eventType == WTS_CONSOLE_CONNECT ||
            eventType == WTS_CONSOLE_DISCONNECT || eventType == WTS_REMOTE_DISCONNECT)) {
            ++gConsoleGeneration;
            if (eventType == WTS_SESSION_LOCK) {
                gAutomaticUnlock.observe(AutomaticUnlockEvent::lock);
            } else if (eventType == WTS_SESSION_UNLOCK || eventType == WTS_SESSION_LOGON ||
                       eventType == WTS_SESSION_LOGOFF || eventType == WTS_CONSOLE_DISCONNECT ||
                       eventType == WTS_REMOTE_DISCONNECT) {
                gAutomaticUnlock.observe(AutomaticUnlockEvent::reset);
            }
            if (eventType != WTS_SESSION_UNLOCK) ++gIdentityGeneration;
            if (eventType != WTS_SESSION_LOCK && eventType != WTS_SESSION_UNLOCK) {
                ++gConnectionGeneration;
                ++gUnlockHistoryGeneration;
            }
        }
        {
            std::lock_guard lock(gHandlerMutex);
            if (gHandler) gHandler->notifyStateChange();
        }
        return NO_ERROR;
    }
    return ERROR_CALL_NOT_IMPLEMENTED;
}

void servePipe(const HANDLE pipe, Handler& handler) {
    const auto reportIoFailure = [](const wchar_t* stage) {
        const auto message = std::wstring(L"saved credential pipe ") + stage + L" failed; win32=" +
            std::to_wstring(GetLastError()) + L"\n";
        OutputDebugStringW(message.c_str());
    };
    while (!gStopping) {
        if (!connectPipe(pipe, gPipeStopEvent)) {
            const DWORD error = GetLastError();
            reportIoFailure(L"connect");
            if (!gStopping && (error == ERROR_NO_DATA || error == ERROR_BROKEN_PIPE || error == ERROR_PIPE_NOT_CONNECTED)) {
                if (!DisconnectNamedPipe(pipe) && GetLastError() != ERROR_PIPE_NOT_CONNECTED)
                    fail("saved credential abandoned connection disconnect failed");
                continue;
            }
            if (!gStopping) gPipeFailed = true;
            gStopping = true;
            return;
        }
        const PipeIoContext context{GetTickCount64() + kPipeTransferLifetimeMs, gPipeStopEvent};
        if (!gStopping) {
            Packet request;
            if (!readPacket(pipe, request, context)) {
                reportIoFailure(L"request read");
            } else if (request.result != Result::success) {
                SetLastError(ERROR_INVALID_DATA);
                reportIoFailure(L"request validation");
            } else if (!gStopping) {
                auto response = handler.process(pipe, request);
                if (!writePacket(pipe, response, context)) {
                    reportIoFailure(L"response write");
                } else if (!awaitReplyAcknowledgment(pipe, request.operation, context)) {
                    reportIoFailure(L"reply acknowledgment");
                }
            }
        }
        if (!DisconnectNamedPipe(pipe)) {
            const DWORD error = GetLastError();
            reportIoFailure(L"disconnect");
            if (error != ERROR_PIPE_NOT_CONNECTED) fail("saved credential pipe disconnect failed");
        }
    }
}

void WINAPI serviceMain(DWORD, LPWSTR*) {
    gStatusHandle = RegisterServiceCtrlHandlerExW(kServiceName, serviceControl, nullptr);
    if (gStatusHandle == nullptr) return;
    reportServiceState(SERVICE_START_PENDING);
    HPOWERNOTIFY lidNotification = nullptr;
    try {
        {
            SYSTEM_POWER_CAPABILITIES capabilities{};
            if (!GetPwrCapabilities(&capabilities)) {
                // Unknown hardware state must fail closed for unattended unlock,
                // without taking manual verification offline.
                gAutomaticUnlock.observe(AutomaticUnlockEvent::lidClosed);
                OutputDebugStringW(L"[SavedCredential] lid presence unavailable; automatic unlock blocked\n");
            } else if (capabilities.LidPresent) {
                // A laptop must report its initial lid state before auto-unlock is
                // allowed. Desktops without a lid retain the existing wake behavior.
                gAutomaticUnlock.observe(AutomaticUnlockEvent::lidClosed);
                lidNotification = RegisterPowerSettingNotification(
                    gStatusHandle, &GUID_LIDSWITCH_STATE_CHANGE, DEVICE_NOTIFY_SERVICE_HANDLE);
                if (!lidNotification)
                    OutputDebugStringW(L"[SavedCredential] lid notification unavailable; automatic unlock remains blocked\n");
            }
            // Services receive console monitor power events even when the user
            // session is locked. Normal screen wake does not require S3 sleep.
            const HPOWERNOTIFY displayNotification = RegisterPowerSettingNotification(
                gStatusHandle, &GUID_CONSOLE_DISPLAY_STATE, DEVICE_NOTIFY_SERVICE_HANDLE);
            if (!displayNotification)
                OutputDebugStringW(L"[SavedCredential] console display notification unavailable; session-lock trigger remains available\n");
            Handler handler;
            PSECURITY_DESCRIPTOR descriptor = nullptr;
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    L"D:P(A;;GA;;;SY)(A;;0x0012019B;;;AU)", SDDL_REVISION_1,
                    &descriptor, nullptr)) fail("saved credential pipe ACL creation failed");
            SECURITY_ATTRIBUTES attributes{};
            attributes.nLength = sizeof(attributes);
            attributes.lpSecurityDescriptor = descriptor;
            const HANDLE rawPipe = CreateNamedPipeW(kPipeName,
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1, kMaxPacket + 16, kMaxPacket + 16, 0, &attributes);
            LocalFree(descriptor);
            Handle pipe(rawPipe);
            if (pipe.value == INVALID_HANDLE_VALUE) fail("saved credential pipe creation failed");
            reportServiceState(SERVICE_RUNNING);
            servePipe(pipe.value, handler);
            gStopping = true;
            if (displayNotification && !UnregisterPowerSettingNotification(displayNotification))
                OutputDebugStringW(L"[SavedCredential] console display notification unregister failed\n");
        }
        reportServiceState(SERVICE_STOPPED,
            gPipeFailed.load() ? ERROR_SERVICE_SPECIFIC_ERROR : NO_ERROR);
    } catch (...) {
        OutputDebugStringW(winrt::to_message().c_str());
        reportServiceState(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR);
    }
    if (lidNotification && !UnregisterPowerSettingNotification(lidNotification))
        OutputDebugStringW(L"[SavedCredential] lid notification unregister failed\n");
}

} // namespace

int wmain() {
    Handle stopEvent(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!stopEvent.value) {
        const auto message = L"saved credential pipe stop event creation failed; win32=" + std::to_wstring(GetLastError());
        OutputDebugStringW(message.c_str());
        return 1;
    }
    gPipeStopEvent = stopEvent.value;
    SERVICE_TABLE_ENTRYW table[] = {{const_cast<LPWSTR>(kServiceName), serviceMain}, {nullptr, nullptr}};
    return StartServiceCtrlDispatcherW(table) ? 0 : 1;
}
