// Created by Rui MA on 13 Oct 2026

#include <Windows.h>
#undef GetCurrentTime
#include "PresenceAuthorization.h"

namespace unlock_windows::system_ble {
PresenceEvidence presenceEvidence(const Session& session, const RssiSampler& sampler) {
    return detail::collectPresenceEvidence(session, sampler);
}

void verifyUnlockPresence(Session& session, RssiSampler& sampler, std::uint64_t started,
    std::uint64_t deadline, int threshold, const std::function<void(const std::string&)>& report, bool sampleDuringConnect,
    std::optional<ConnectionTarget> reconnectHint) {
    auto target = sampleDuringConnect ? session.readySamplingTarget() : std::nullopt;
    if (!target && sampleDuringConnect) target = std::move(reconnectHint);
    detail::verifyUnlockPresence(session, sampler, started, deadline, threshold, report,
        [] { return GetTickCount64(); }, [&sampler] {
            const auto observed = sampler.changeGeneration();
            return [&sampler, observed] { sampler.waitForChange(observed); };
        }, std::move(target), sampleDuringConnect);
}
}
