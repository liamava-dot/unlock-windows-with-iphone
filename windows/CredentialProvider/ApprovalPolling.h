#pragma once

#include "../SavedCredential/SavedCredentialIpc.h"

namespace unlock_windows::credential_provider {
inline constexpr DWORD approvalPollInterval(saved_credential::AuthenticationStage stage) noexcept {
    using saved_credential::AuthenticationStage;
    // Approval may arrive between the offer query and the status query. Keep
    // polling quickly until the offer has been claimed, including approved.
    return stage == AuthenticationStage::verifying || stage == AuthenticationStage::approved ? 100 : 500;
}

// If a successful offer query returned nothing but the following status query
// has just entered approved, check once more immediately. Status itself never
// constitutes an offer; repeat rounds, unavailable status and errors retain the
// original cadence.
inline constexpr DWORD approvalNextPollInterval(saved_credential::AuthenticationStage stage,
    bool previousApproved, bool emptySuccessfulOffer) noexcept {
    using saved_credential::AuthenticationStage;
    if (stage == AuthenticationStage::approved && !previousApproved && emptySuccessfulOffer) return 0;
    return approvalPollInterval(stage);
}
}
