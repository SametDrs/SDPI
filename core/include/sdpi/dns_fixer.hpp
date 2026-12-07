#pragma once

#include <cstdint>
#include <functional>
#include <memory>

namespace discorddpi {

struct EngineStatsSnapshot;
struct ParsedPacket;

class DnsFixer {
public:
    using SendPacket = std::function<bool(const uint8_t*, uint32_t, const void*)>;

    explicit DnsFixer(bool enabled);
    ~DnsFixer();

    void start(SendPacket send_packet);
    void stop();

    void set_enabled(bool enabled) noexcept;
    [[nodiscard]] bool enabled() const noexcept;

    // Called for outbound UDP/53. A false result leaves reinjection to the caller.
    [[nodiscard]] bool try_handle(
        const ParsedPacket& parsed,
        const uint8_t* packet,
        uint32_t packet_len,
        const void* windivert_addr) noexcept;

    void populate_stats(EngineStatsSnapshot& stats) const noexcept;

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace discorddpi
