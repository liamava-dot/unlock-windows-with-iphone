#pragma once

#include <chrono>
#include <memory>
#include <semaphore>
#include <thread>

namespace unlock_windows::system_ble::detail {
// A completion notification wakes the worker; it is not proof of success.
// The original periodic check still enforces cancellation/context/deadlines.
template<class Operation, class Status, class OnPending, class OnRegistrationFailure>
void waitWhileStarted(const Operation& operation, Status started, OnPending onPending,
    OnRegistrationFailure onRegistrationFailure) {
    constexpr auto heartbeat = std::chrono::milliseconds(20);
    std::shared_ptr<std::binary_semaphore> wake;
    bool triedRegistration = false;
    while (operation.Status() == started) {
        onPending();
        if (!triedRegistration) {
            triedRegistration = true;
            try {
                wake = std::make_shared<std::binary_semaphore>(0);
                // May run inline, or after this worker sees terminal Status.
                // Own only this operation's signal, never the operation/session.
                operation.Completed([wake](const auto&, auto) noexcept { wake->release(); });
            } catch (...) {
                // The operation is already in flight. Drain it as before.
                wake.reset();
                onRegistrationFailure();
            }
        }
        if (wake) (void)wake->try_acquire_for(heartbeat);
        else std::this_thread::sleep_for(heartbeat);
    }
}
}
