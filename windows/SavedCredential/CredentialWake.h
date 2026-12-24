#pragma once

#include <Windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <cwchar>
#include <cstddef>

namespace unlock_windows::saved_credential {
// This is a latency hint only. No identity, offer, nonce, password, or
// authorization is carried by the event. Every wake still uses verified IPC.
inline constexpr wchar_t kCredentialWakeSddl[] = L"O:SYD:P(A;;GA;;;SY)";
inline bool credentialWakeName(DWORD session, wchar_t (&name)[96]) noexcept {
    if (session == 0xffffffff) return false;
    return std::swprintf(name, 96, L"Global\\UnlockWindowsWithIPhone-QueryWake-v1-%lu",
        static_cast<unsigned long>(session)) > 0;
}

// Named objects can be pre-created by another local process. Accept only
// a SYSTEM-owned, SYSTEM-only DACL. Any collision falls back to polling.
inline bool systemOnlyWakeDescriptor(PSECURITY_DESCRIPTOR descriptor) noexcept {
    if (!descriptor || !IsValidSecurityDescriptor(descriptor)) return false;
    PSID owner = nullptr;
    PACL acl = nullptr;
    BOOL defaulted = FALSE, present = FALSE;
    if (!GetSecurityDescriptorOwner(descriptor, &owner, &defaulted) ||
        !owner || !IsWellKnownSid(owner, WinLocalSystemSid) ||
        !GetSecurityDescriptorDacl(descriptor, &present, &acl, &defaulted) ||
        !present || !acl || !IsValidAcl(acl) || acl->AceCount != 1) return false;
    void* rawAce = nullptr;
    if (!GetAce(acl, 0, &rawAce) || !rawAce) return false;
    const auto* header = static_cast<const ACE_HEADER*>(rawAce);
    if (header->AceType != ACCESS_ALLOWED_ACE_TYPE || header->AceFlags != 0 ||
        header->AceSize != offsetof(ACCESS_ALLOWED_ACE, SidStart) + sizeof(SID)) return false;
    const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(rawAce);
    return (ace->Mask == EVENT_ALL_ACCESS || ace->Mask == GENERIC_ALL) &&
        IsWellKnownSid(const_cast<DWORD*>(&ace->SidStart), WinLocalSystemSid);
}

inline bool systemOnlyWakeEvent(HANDLE event) noexcept {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const auto error = GetSecurityInfo(event, SE_KERNEL_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        nullptr, nullptr, nullptr, nullptr, &descriptor);
    const bool valid = error == ERROR_SUCCESS && systemOnlyWakeDescriptor(descriptor);
    if (descriptor) LocalFree(descriptor);
    return valid;
}

// Service requests only modify and inspect access. LogonUI requests only
// wait and inspect access. No inherited handles; auto reset coalesces events.
inline HANDLE createCredentialWake(DWORD session) noexcept {
    wchar_t name[96]{};
    if (!credentialWakeName(session, name)) return nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(kCredentialWakeSddl,
            SDDL_REVISION_1, &descriptor, nullptr)) return nullptr;
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
    const auto event = CreateEventExW(&attributes, name, 0, EVENT_MODIFY_STATE | READ_CONTROL);
    LocalFree(descriptor);
    if (event && !systemOnlyWakeEvent(event)) { CloseHandle(event); return nullptr; }
    return event;
}

inline HANDLE openCredentialWake(DWORD session) noexcept {
    wchar_t name[96]{};
    if (!credentialWakeName(session, name)) return nullptr;
    const auto event = OpenEventW(SYNCHRONIZE | READ_CONTROL, FALSE, name);
    if (event && !systemOnlyWakeEvent(event)) { CloseHandle(event); return nullptr; }
    return event;
}

inline DWORD waitForCredentialWake(HANDLE stop, HANDLE wake, DWORD interval) noexcept {
    if (!wake) return WaitForSingleObject(stop, interval);
    const HANDLE events[]{stop, wake};
    return WaitForMultipleObjects(2, events, FALSE, interval);
}
}
