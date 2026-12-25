#pragma once

#include "../SavedCredential/SavedCredentialIpc.h"
#include <utility>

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

struct ApprovalRound final {
    std::optional<saved_credential::AuthenticationStatus> status;
    std::optional<saved_credential::AutoSubmitOffer> offer;
    bool automaticStarted = false;
    bool emptyOffer = false;

    saved_credential::AuthenticationStage stage() const noexcept {
        using saved_credential::AuthenticationStage;
        if (offer) return AuthenticationStage::approved;
        return status ? status->stage : AuthenticationStage::idle;
    }
};

// Previous state only orders the IPC calls. The service checks the current
// locked console, policy, wake ticket and identity on every automatic start.
// Neither an approved status nor a wake notification is an offer.
template<class Query>
HRESULT pollApproval(saved_credential::AuthenticationStage previous, bool enabled,
    Query query, ApprovalRound& round) {
    using namespace saved_credential;
    round = {};
    const auto active = [](AuthenticationStage stage) {
        return stage == AuthenticationStage::verifying || stage == AuthenticationStage::approved;
    };
    const auto tryStart = [&] {
        Packet reply;
        if (FAILED(query(Operation::beginAutomaticVerification, reply)) || reply.result != Result::success)
            return false;
        AuthenticationStatus started;
        if (!decodeAuthenticationStatus(reply.payload.value.data(), reply.payload.value.size(), started) ||
            started.stage != AuthenticationStage::verifying) return false;
        round.status = std::move(started);
        round.automaticStarted = true;
        return true;
    };
    const auto takeOffer = [&]() -> HRESULT {
        Packet reply;
        const auto hr = query(Operation::takeAutoSubmitOffer, reply);
        if (FAILED(hr)) return hr;
        if (reply.result != Result::success) return E_ACCESSDENIED;
        if (reply.payload.value.empty()) {
            round.emptyOffer = true;
            return S_OK;
        }
        AutoSubmitOffer received;
        if (!decodeAutoSubmitOffer(reply.payload.value.data(), reply.payload.value.size(), received))
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        round.offer = received;
        return S_OK;
    };

    // A successful start or offer can go straight to the UI. On an idle
    // round there is no need to ask for an offer unless status says approved.
    if (active(previous)) {
        const auto hr = takeOffer();
        if (FAILED(hr) || round.offer) return hr;
    } else if (enabled && tryStart()) return S_OK;

    Packet reply;
    const auto hr = query(Operation::verificationStatus, reply);
    if (FAILED(hr)) return hr;
    if (reply.result != Result::success) return E_ACCESSDENIED;
    AuthenticationStatus status;
    if (!decodeAuthenticationStatus(reply.payload.value.data(), reply.payload.value.size(), status))
        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    round.status = std::move(status);
    if (round.stage() == AuthenticationStage::approved && !round.emptyOffer) return takeOffer();
    // A new wake can coincide with the previous request ending. Don't
    // postpone that ticket until the next idle timer or try it twice.
    if (enabled && active(previous) && !active(round.stage())) tryStart();
    return S_OK;
}
}
