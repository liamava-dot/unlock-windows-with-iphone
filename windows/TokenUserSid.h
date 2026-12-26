#pragma once

#include <Windows.h>

namespace unlock_windows {
// The SID returned by GetTokenInformation points into this caller-owned buffer.
class TokenUserSid final {
    alignas(TOKEN_USER) BYTE data_[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
public:
    PSID read(HANDLE token) noexcept {
        DWORD size = 0;
        if (!GetTokenInformation(token, TokenUser, data_, sizeof(data_), &size)) return nullptr;
        if (size >= sizeof(TOKEN_USER)) {
            const auto sid = reinterpret_cast<const TOKEN_USER*>(data_)->User.Sid;
            if (sid && IsValidSid(sid)) return sid;
        }
        SetLastError(ERROR_INVALID_SID);
        return nullptr;
    }
};
}
