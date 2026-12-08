#include "sdpi/engine_log.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <chrono>

namespace discorddpi {
namespace {

constexpr std::uintmax_t kMaxLogSize = 5 * 1024 * 1024;
constexpr std::size_t kMaxQueuedLines = 4096;
constexpr std::size_t kMaxQueuedBytes = 1024 * 1024;
constexpr std::size_t kWakeLines = kMaxQueuedLines / 2;
constexpr std::size_t kWakeBytes = kMaxQueuedBytes / 2;
constexpr std::size_t kWriteChunk = 64 * 1024;
constexpr auto kFlushInterval = std::chrono::milliseconds(250);

std::string format_line(std::string_view message) {
    SYSTEMTIME now{};
    GetSystemTime(&now);
    return std::format("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z {}\n",
                       now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond,
                       now.wMilliseconds, message);
}

std::wstring final_path(HANDLE handle) {
    std::wstring path(MAX_PATH, L'\0');
    for (;;) {
        const DWORD length = GetFinalPathNameByHandleW(
            handle, path.data(), static_cast<DWORD>(path.size()), FILE_NAME_NORMALIZED | VOLUME_NAME_NT);
        if (length == 0) {
            return {};
        }
        if (length < path.size()) {
            path.resize(length);
            return path;
        }
        path.resize(length); // Too small: length includes the terminating null.
    }
}

bool same_path(std::wstring_view left, std::wstring_view right) noexcept {
    return !left.empty() && left.size() == right.size() &&
           CompareStringOrdinal(left.data(), static_cast<int>(left.size()), right.data(),
                                static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
}

} // namespace

std::string quote_log_field(std::string_view value) {
    constexpr char hex[] = "0123456789abcdef";
    std::string quoted = "\"";
    for (const unsigned char ch : value) {
        if (ch < 0x20 || ch == 0x7f) {
            quoted += "\\x";
            quoted += hex[ch >> 4];
            quoted += hex[ch & 0x0f];
        } else {
            if (ch == '"' || ch == '\\') {
                quoted += '\\';
            }
            quoted += static_cast<char>(ch);
        }
    }
    quoted += '"';
    return quoted;
}

EngineLog::EngineLog(std::filesystem::path path) : path_(std::move(path)) {
    if (path_.empty()) {
        return;
    }
    try {
        if (!open_file()) {
            close_handles();
            return;
        }
        writer_ = std::thread(&EngineLog::writer_loop, this);
        enabled_ = true;
    } catch (...) {
        close_handles();
    }
}

EngineLog::~EngineLog() {
    {
        std::lock_guard lock(mutex_);
        stopping_ = true;
    }
    wake_.notify_one();
    if (writer_.joinable()) {
        writer_.join(); // The writer drains the queue before it exits.
    }
    close_handles();
}

bool EngineLog::open_file() {
    // The engine runs elevated while the log directory may be user-writable.
    // Never follow a reparse point at the directory or the file, keep the
    // directory pinned, and verify the file really lives in that directory.
    std::error_code error;
    const std::filesystem::path full = std::filesystem::absolute(path_, error);
    if (error || !full.has_filename() || !full.has_parent_path()) {
        return false;
    }
    const std::filesystem::path parent = full.parent_path();
    std::filesystem::create_directories(parent, error);
    if (error) {
        return false;
    }

    // Requesting FILE_LIST_DIRECTORY makes the missing FILE_SHARE_DELETE
    // effective, so the directory cannot be renamed or replaced while open.
    const HANDLE directory = CreateFileW(
        parent.c_str(), FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (directory == INVALID_HANDLE_VALUE) {
        return false;
    }
    directory_ = directory;
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(directory, &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        return false;
    }

    const HANDLE file = CreateFileW(
        full.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    file_ = file;
    info = {};
    if (GetFileType(file) != FILE_TYPE_DISK || !GetFileInformationByHandle(file, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0 ||
        info.nNumberOfLinks != 1) {
        return false;
    }

    std::wstring directory_path = final_path(directory);
    const std::wstring file_path = final_path(file);
    while (directory_path.size() > 1 && directory_path.back() == L'\\') {
        directory_path.pop_back();
    }
    const auto separator = file_path.find_last_of(L'\\');
    if (separator == std::wstring::npos ||
        !same_path(directory_path, std::wstring_view(file_path).substr(0, separator))) {
        return false;
    }

    LARGE_INTEGER end{};
    if (!SetFilePointerEx(file, LARGE_INTEGER{}, &end, FILE_END) || end.QuadPart < 0) {
        return false;
    }
    size_ = static_cast<std::uintmax_t>(end.QuadPart);
    return true;
}

void EngineLog::enqueue(std::string_view message) {
    std::string line = format_line(message);
    const std::size_t size = line.size();
    bool wake = false;
    {
        std::lock_guard lock(mutex_);
        if (stopping_ || queue_.size() >= kMaxQueuedLines || size > kMaxQueuedBytes - queued_bytes_) {
            dropped_.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        queue_.push_back(std::move(line));
        queued_bytes_ += size;
        // Wake the idle writer for the first line, then only when a threshold is first crossed.
        wake = queue_.size() == 1 || queue_.size() == kWakeLines ||
               (queued_bytes_ >= kWakeBytes && queued_bytes_ - size < kWakeBytes);
    }
    if (wake) {
        wake_.notify_one();
    }
}

void EngineLog::writer_loop() noexcept {
    std::deque<std::string> batch;
    std::uint64_t reported_drops = 0;
    for (;;) {
        bool stop = false;
        {
            std::unique_lock lock(mutex_);
            wake_.wait(lock, [this] { return stopping_ || !queue_.empty(); });
            // Batch lines for up to one flush interval unless the queue fills up.
            wake_.wait_for(lock, kFlushInterval, [this] {
                return stopping_ || queue_.size() >= kWakeLines || queued_bytes_ >= kWakeBytes;
            });
            batch.swap(queue_);
            queued_bytes_ = 0;
            stop = stopping_;
        }
        const std::uint64_t drops = dropped_.load(std::memory_order_relaxed);
        if (drops != reported_drops) {
            try {
                batch.push_back(format_line(std::format("log dropped_lines={}", drops - reported_drops)));
                reported_drops = drops;
            } catch (...) {
                // Report the drops with the next batch.
            }
        }
        write_batch(batch);
        batch.clear();
        if (stop) {
            return;
        }
    }
}

void EngineLog::write_batch(std::deque<std::string>& batch) noexcept {
    std::string buffer;
    try {
        buffer.reserve(kWriteChunk);
    } catch (...) {
        // Without a buffer every line is written on its own.
    }
    const auto flush = [&]() noexcept {
        if (!buffer.empty()) {
            (void)write_raw(buffer);
            buffer.clear();
        }
    };
    for (const std::string& line : batch) {
        if (line.size() > kMaxLogSize) {
            continue;
        }
        if (size_ + buffer.size() + line.size() > kMaxLogSize) {
            flush();
            if (!rotate()) {
                return;
            }
        }
        if (buffer.size() + line.size() > buffer.capacity()) {
            flush();
        }
        if (line.size() > buffer.capacity()) {
            (void)write_raw(line);
        } else {
            buffer.append(line); // Fits in the reserved capacity: no allocation.
        }
    }
    flush();
}

bool EngineLog::write_raw(std::string_view data) noexcept {
    while (!data.empty()) {
        DWORD written = 0;
        if (!WriteFile(static_cast<HANDLE>(file_), data.data(), static_cast<DWORD>(data.size()), &written,
                       nullptr) ||
            written == 0) {
            return false;
        }
        size_ += written;
        data.remove_prefix(written);
    }
    return true;
}

bool EngineLog::rotate() noexcept {
    // Truncate through the validated handle; never reopen the path.
    const auto file = static_cast<HANDLE>(file_);
    if (!SetFilePointerEx(file, LARGE_INTEGER{}, nullptr, FILE_BEGIN)) {
        return false;
    }
    if (!SetEndOfFile(file)) {
        (void)SetFilePointerEx(file, LARGE_INTEGER{}, nullptr, FILE_END);
        return false;
    }
    size_ = 0;
    return true;
}

void EngineLog::close_handles() noexcept {
    if (file_ != nullptr) {
        CloseHandle(static_cast<HANDLE>(file_));
        file_ = nullptr;
    }
    if (directory_ != nullptr) {
        CloseHandle(static_cast<HANDLE>(directory_));
        directory_ = nullptr;
    }
}

} // namespace discorddpi
