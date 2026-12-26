#pragma once

#include "../SavedCredential/SavedCredentialIpc.h"
#include <utility>

namespace unlock_windows::credential_provider {
struct ApprovalRound final {
    std::optional<saved_credential::AuthenticationStatus> status;
    std::optional<saved_credential::AutoSubmitOffer> offer;
    bool automaticStarted = false;

    // Normal progress polls do not change the waiting UI. Starts, offers,
    // failures (including a missing reply) and lost requests must reach it.
    bool needsUiUpdate() const noexcept {
        using saved_credential::AuthenticationStage;
        return automaticStarted || offer || !status || status->stage == AuthenticationStage::idle ||
            status->stage == AuthenticationStage::failed || status->stage == AuthenticationStage::consumed;
    }

    DWORD pollInterval() const noexcept {
        using saved_credential::AuthenticationStage;
        const auto stage = status ? status->stage : AuthenticationStage::idle;
        return offer || stage == AuthenticationStage::verifying || stage == AuthenticationStage::approved ? 100 : 500;
    }
};

template<class Query>
HRESULT pollApproval(bool enabled, Query query, ApprovalRound& round) {
    using namespace saved_credential;
    round = {};
    Packet reply;
    const auto hr = query(enabled ? Operation::pollAutomaticApproval : Operation::pollApproval, reply);
    if (FAILED(hr)) return hr;
    if (reply.result != Result::success) return E_ACCESSDENIED;
    const auto& bytes = reply.payload.value;
    const auto invalid = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    if (bytes.empty()) return invalid;
    const auto kind = static_cast<ApprovalReply>(bytes.front());
    if (kind == ApprovalReply::offer) {
        AutoSubmitOffer offer;
        if (!decodeAutoSubmitOffer(bytes.data() + 1, bytes.size() - 1, offer)) return invalid;
        round.offer = offer;
    } else {
        AuthenticationStatus status;
        if (!decodeAuthenticationStatus(bytes.data() + 1, bytes.size() - 1, status)) return invalid;
        if (kind == ApprovalReply::automaticStarted && enabled && status.stage == AuthenticationStage::verifying)
            round.automaticStarted = true;
        else if (kind != ApprovalReply::status) return invalid;
        round.status = std::move(status);
    }
    return S_OK;
}
}
