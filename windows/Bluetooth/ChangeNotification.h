#pragma once

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>

namespace unlock_windows::system_ble::detail {
// Capture before inspecting state; a notification between inspection and
// waiting is retained. A wake is never evidence and never extends a deadline.
class ChangeNotification final {
public:
    std::uint64_t generation() const {
        std::lock_guard lock(mutex_);
        return generation_;
    }

    void notify() {
        {
            std::lock_guard lock(mutex_);
            ++generation_;
        }
        changed_.notify_all();
    }

    void wait(std::uint64_t observed, std::chrono::milliseconds timeout = std::chrono::milliseconds(20)) {
        std::unique_lock lock(mutex_);
        changed_.wait_for(lock, timeout,
            [&] { return generation_ != observed; });
    }

private:
    mutable std::mutex mutex_;
    std::condition_variable changed_;
    std::uint64_t generation_ = 0;
};
}
