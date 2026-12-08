#pragma once

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <format>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

namespace discorddpi {

std::string quote_log_field(std::string_view value);

// Non-blocking file logger. write() only formats the line and appends it to a
// bounded in-memory queue; a background thread performs all file I/O and
// rotation. Lines are dropped (and counted) when the queue is full.
class EngineLog {
public:
    explicit EngineLog(std::filesystem::path path);
    ~EngineLog();

    EngineLog(const EngineLog&) = delete;
    EngineLog& operator=(const EngineLog&) = delete;

    [[nodiscard]] bool enabled() const noexcept { return enabled_; }

    template <typename... Args>
    void write(std::format_string<Args...> format, Args&&... args) noexcept {
        if (enabled_) {
            try {
                enqueue(std::format(format, std::forward<Args>(args)...));
            } catch (...) {
                // Logging failures must never interrupt packet handling.
                dropped_.fetch_add(1, std::memory_order_relaxed);
            }
        }
    }

private:
    bool open_file();
    void enqueue(std::string_view message);
    void writer_loop() noexcept;
    void write_batch(std::deque<std::string>& batch) noexcept;
    bool write_raw(std::string_view data) noexcept;
    bool rotate() noexcept;
    void close_handles() noexcept;

    std::filesystem::path path_;
    void* file_{nullptr};      // HANDLE, opened without following reparse points.
    void* directory_{nullptr}; // HANDLE that pins the parent directory against rename.
    std::uintmax_t size_{0};   // Only touched by the constructor and the writer thread.

    std::mutex mutex_;
    std::condition_variable wake_;
    std::deque<std::string> queue_;
    std::size_t queued_bytes_{0};
    bool stopping_{false};
    std::atomic<std::uint64_t> dropped_{0};
    std::thread writer_;
    bool enabled_{false}; // Written only by the constructor.
};

} // namespace discorddpi
