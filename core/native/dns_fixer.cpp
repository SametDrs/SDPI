#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <winhttp.h>
#include "windivert.h"

#include "sdpi/dns_fixer.hpp"
#include "sdpi/engine_log.hpp"
#include "sdpi/types.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <mutex>
#include <new>
#include <optional>
#include <span>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace discorddpi {
namespace {

using Bytes = std::span<const uint8_t>;
using InternetHandle = std::unique_ptr<void, decltype(&WinHttpCloseHandle)>;

constexpr std::size_t kHeaderSize = 12;
constexpr std::size_t kQuestionTailSize = 4;
constexpr std::size_t kMaxNameSize = 255;
constexpr std::size_t kUdpHeaderSize = 8;
constexpr std::size_t kIpv4HeaderSize = 20;
constexpr std::size_t kIpv6HeaderSize = 40;
constexpr std::size_t kMaxDnsResponse = 512;
constexpr std::size_t kARecordSize = 16;
constexpr std::size_t kMaxAnswers = (kMaxDnsResponse - kHeaderSize - 5) / kARecordSize;
constexpr std::size_t kMaxQueue = 256;
constexpr std::size_t kMaxCacheEntries = 1024;
constexpr std::size_t kMaxDohBody = 65535;
constexpr int kDohIoTimeoutMs = 1200;
constexpr auto kQueryTimeout = std::chrono::seconds(5);
constexpr uint16_t kTypeA = 1;
constexpr uint16_t kTypeCname = 5;
constexpr uint16_t kTypeOpt = 41;
constexpr uint16_t kClassIn = 1;
constexpr uint16_t kQr = 0x8000;
constexpr uint16_t kTc = 0x0200;
constexpr uint16_t kRd = 0x0100;
constexpr uint16_t kRa = 0x0080;

constexpr std::string_view kDiscordDomains[] = {
    "discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media",
    "discordcdn.com", "discord.co", "discord.new", "discordstatus.com", "dis.gd",
};
constexpr std::string_view kResolvers[] = {"1.1.1.1", "1.0.0.1", "8.8.8.8"};

constexpr uint16_t read_u16(const uint8_t* bytes) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(bytes[0]) << 8) | bytes[1]);
}

uint32_t read_u32(const uint8_t* bytes) noexcept {
    return (static_cast<uint32_t>(read_u16(bytes)) << 16) | read_u16(bytes + 2);
}

void write_u16(uint8_t* bytes, uint16_t value) noexcept {
    bytes[0] = static_cast<uint8_t>(value >> 8);
    bytes[1] = static_cast<uint8_t>(value);
}

void write_u32(uint8_t* bytes, uint32_t value) noexcept {
    write_u16(bytes, static_cast<uint16_t>(value >> 16));
    write_u16(bytes + 2, static_cast<uint16_t>(value));
}

struct DnsName {
    // Keep label lengths in the key so a literal '.' within a label stays distinct.
    std::array<char, kMaxNameSize> wire{};
    std::size_t size{0};

    [[nodiscard]] std::string_view view() const noexcept { return {wire.data(), size}; }
};

bool read_name(Bytes message, std::size_t& cursor, DnsName& name, bool compress) noexcept {
    std::size_t pos = cursor;
    std::size_t limit = message.size();
    unsigned jumps = 0;
    name.size = 0;
    while (pos < limit) {
        const uint8_t len = message[pos++];
        if ((len & 0xc0) == 0xc0) {
            if (!compress || pos == limit || ++jumps > 128) {
                return false;
            }
            const std::size_t target = (static_cast<std::size_t>(len & 0x3f) << 8) | message[pos];
            // Each pointer must end the current name and refer to already encoded data.
            // Lowering the limit also rejects names that revisit the same bytes.
            if (target < kHeaderSize || target >= pos - 1) {
                return false;
            }
            if (jumps == 1) {
                cursor = pos + 1;
            }
            limit = pos - 1;
            pos = target;
            continue;
        }
        if (len > 63 || len > limit - pos || name.size + 1 + len > name.wire.size()) {
            return false;
        }
        name.wire[name.size++] = static_cast<char>(len);
        if (len == 0) {
            if (jumps == 0) {
                cursor = pos;
            }
            return true;
        }
        for (unsigned i = 0; i < len; ++i) {
            const uint8_t byte = message[pos++];
            name.wire[name.size++] = static_cast<char>(
                byte >= 'A' && byte <= 'Z' ? byte + ('a' - 'A') : byte);
        }
    }
    return false;
}

bool matches_domain(std::string_view wire, std::string_view domain) noexcept {
    // In wire format, the label length bytes replace dots, plus the first length and root.
    while (wire.size() > domain.size() + 2) {
        wire.remove_prefix(1 + static_cast<uint8_t>(wire.front()));
    }
    while (wire.size() > 1) {
        const std::size_t dot = domain.find('.');
        const std::string_view label = domain.substr(0, dot);
        const auto len = static_cast<uint8_t>(wire.front());
        if (len != label.size() || wire.substr(1, len) != label) {
            return false;
        }
        wire.remove_prefix(1 + len);
        if (dot == std::string_view::npos) {
            return wire.size() == 1;
        }
        domain.remove_prefix(dot + 1);
    }
    return false;
}

struct Question {
    DnsName name;
    uint16_t type{0};
    std::size_t end{0};
};

void log_query(EngineLog& log, const Question& question, const WINDIVERT_ADDRESS& address,
               Bytes packet, std::size_t udp_offset, std::string_view action) noexcept {
    if (!log.enabled()) {
        return;
    }
    try {
        std::string name;
        auto labels = question.name.view();
        while (labels.size() > 1) {
            const auto len = static_cast<uint8_t>(labels.front());
            if (!name.empty()) {
                name += '.';
            }
            name.append(labels.substr(1, len));
            labels.remove_prefix(1 + len);
        }
        const auto version = packet[0] >> 4;
        log.write("dns qname={} qtype={} ip_version={} if_idx={} impostor={} "
                  "ip_next_header={} udp_offset={} action={}",
                  quote_log_field(name.empty() ? "." : name), question.type, version,
                  address.Network.IfIdx, static_cast<bool>(address.Impostor),
                  packet[version == 6 ? 6 : 9], udp_offset, action);
    } catch (const std::bad_alloc&) {
    }
}

bool read_question(Bytes message, Question& question, bool compress) noexcept {
    std::size_t cursor = kHeaderSize;
    if (!read_name(message, cursor, question.name, compress) ||
        message.size() - cursor < kQuestionTailSize) {
        return false;
    }
    question.type = read_u16(message.data() + cursor);
    question.end = cursor + kQuestionTailSize;
    return question.type != 0 && read_u16(message.data() + cursor + 2) == kClassIn;
}

struct Record {
    DnsName owner;
    uint16_t type{0};
    uint16_t rr_class{0};
    uint32_t ttl{0};
    std::size_t data_offset{0};
    std::size_t data_size{0};
};

bool read_record(Bytes message, std::size_t& cursor, Record& record, bool compress) noexcept {
    if (!read_name(message, cursor, record.owner, compress) || message.size() - cursor < 10) {
        return false;
    }
    const uint8_t* header = message.data() + cursor;
    record.type = read_u16(header);
    record.rr_class = read_u16(header + 2);
    record.ttl = read_u32(header + 4);
    record.data_size = read_u16(header + 8);
    record.data_offset = cursor + 10;
    if (message.size() - record.data_offset < record.data_size) {
        return false;
    }
    cursor = record.data_offset + record.data_size;
    return true;
}

bool valid_opt(const Record& record, Bytes message) noexcept {
    // EDNS(0) with zero extended RCODE and no reserved flags.
    if (record.owner.size != 1 || (record.ttl & ~0x8000u) != 0) {
        return false;
    }
    auto options = message.subspan(record.data_offset, record.data_size);
    while (!options.empty()) {
        if (options.size() < 4) {
            return false;
        }
        const std::size_t size = read_u16(options.data() + 2);
        if (size > options.size() - 4) {
            return false;
        }
        options = options.subspan(4 + size);
    }
    return true;
}

bool parse_query(Bytes message, Question& question) noexcept {
    constexpr uint16_t kAllowedFlags = kRd | 0x0020 | 0x0010; // RD, AD, CD
    if (message.size() < kHeaderSize || (read_u16(message.data() + 2) & ~kAllowedFlags) != 0 ||
        read_u16(message.data() + 4) != 1 || read_u16(message.data() + 6) != 0 ||
        read_u16(message.data() + 8) != 0 || !read_question(message, question, false)) {
        return false;
    }

    const uint16_t additional = read_u16(message.data() + 10);
    if (additional == 0) {
        return question.end == message.size();
    }
    std::size_t cursor = question.end;
    Record opt;
    return additional == 1 && read_record(message, cursor, opt, false) &&
           opt.type == kTypeOpt && valid_opt(opt, message) && cursor == message.size();
}

constexpr std::optional<std::size_t> find_udp_header(Bytes packet) noexcept {
    if (packet.empty()) {
        return std::nullopt;
    }
    std::size_t offset = 0;
    if ((packet[0] >> 4) == 6) {
        if (packet.size() < kIpv6HeaderSize ||
            read_u16(packet.data() + 4) != packet.size() - kIpv6HeaderSize) {
            return std::nullopt;
        }
        offset = kIpv6HeaderSize;
        uint8_t next = packet[6];
        while (next != static_cast<uint8_t>(Protocol::Udp)) {
            if (packet.size() - offset < 8) {
                return std::nullopt;
            }
            if (next == 44) {
                // RFC 6946 atomic fragment: offset zero and M clear, all UDP bytes present.
                if (read_u16(packet.data() + offset + 2) != 0) {
                    return std::nullopt;
                }
                next = packet[offset];
                offset += 8;
                continue;
            }
            if ((next != 0 && next != 43 && next != 60) ||
                (next == 43 && packet[offset + 3] != 0)) {
                return std::nullopt;
            }
            const std::size_t extension_size = 8 * (1 + static_cast<std::size_t>(packet[offset + 1]));
            if (extension_size > packet.size() - offset) {
                return std::nullopt;
            }
            next = packet[offset];
            offset += extension_size;
        }
    } else {
        if (packet.size() < kIpv4HeaderSize || (packet[0] >> 4) != 4 ||
            packet[9] != static_cast<uint8_t>(Protocol::Udp) ||
            read_u16(packet.data() + 2) != packet.size() ||
            (read_u16(packet.data() + 6) & 0x3fffu) != 0) {
            return std::nullopt;
        }
        offset = 4 * (packet[0] & 0x0fu);
        if (offset < kIpv4HeaderSize || offset > packet.size()) {
            return std::nullopt;
        }
    }

    if (packet.size() - offset < kUdpHeaderSize || read_u16(packet.data() + offset + 2) != 53 ||
        read_u16(packet.data() + offset + 4) != packet.size() - offset) {
        return std::nullopt;
    }
    return offset;
}

// Build-time regression checks for UDP/53 sent to fe80::1. Only an atomic
// Fragment header can be removed without reassembling the UDP datagram.
static_assert([] {
    std::array<uint8_t, 56> wire{};
    wire[0] = 0x60;
    wire[5] = 8;
    wire[6] = 17;
    wire[24] = 0xfe;
    wire[25] = 0x80;
    wire[39] = 1;
    wire[43] = 53;
    wire[45] = 8;
    if (find_udp_header(Bytes(wire).first(48)) != 40) {
        return false;
    }
    wire[5] = 16;
    wire[6] = 44;
    wire[40] = 17;
    wire[43] = 0;
    wire[45] = 0;
    wire[51] = 53;
    wire[53] = 8;
    if (find_udp_header(wire) != 48) {
        return false;
    }
    wire[43] = 1; // M flag
    if (find_udp_header(wire)) {
        return false;
    }
    wire[43] = 8; // Nonzero offset
    return !find_udp_header(wire);
}());

struct AnswerSet {
    std::array<std::array<uint8_t, 4>, kMaxAnswers> addresses{};
    std::size_t count{0};
    bool truncated{false};
    uint32_t ttl{3600};
};

struct AnswerRecord {
    std::string owner;
    std::string alias;
    std::array<uint8_t, 4> address{};
    uint32_t ttl{0};
};

std::optional<AnswerSet> parse_doh_response(Bytes message, std::string_view expected_name) {
    Question question;
    if (message.size() < kHeaderSize || read_u16(message.data()) != 0 ||
        read_u16(message.data() + 4) != 1 || !read_question(message, question, true) ||
        question.type != kTypeA || question.name.view() != expected_name) {
        return std::nullopt;
    }
    const uint16_t flags = read_u16(message.data() + 2);
    if ((flags & kQr) == 0 || (flags & (0x780f | kTc | 0x0040)) != 0) {
        return std::nullopt;
    }

    const auto answer_count = read_u16(message.data() + 6);
    const auto authority_count = read_u16(message.data() + 8);
    const auto additional_count = read_u16(message.data() + 10);
    const std::size_t authority_start = answer_count;
    const std::size_t additional_start = authority_start + authority_count;
    const std::size_t record_count = additional_start + additional_count;
    std::size_t cursor = question.end;
    std::vector<AnswerRecord> answers;
    bool saw_opt = false;
    for (std::size_t i = 0; i < record_count; ++i) {
        Record record;
        if (!read_record(message, cursor, record, true)) {
            return std::nullopt;
        }
        if (record.type == kTypeOpt) {
            if (i < additional_start || saw_opt || !valid_opt(record, message)) {
                return std::nullopt;
            }
            saw_opt = true;
        }
        if (i >= authority_start || record.rr_class != kClassIn ||
            (record.type != kTypeA && record.type != kTypeCname)) {
            continue;
        }

        AnswerRecord answer;
        answer.owner = record.owner.view();
        answer.ttl = record.ttl;
        if (record.type == kTypeA) {
            if (record.data_size != answer.address.size()) {
                return std::nullopt;
            }
            std::memcpy(answer.address.data(), message.data() + record.data_offset, record.data_size);
        } else {
            DnsName alias;
            std::size_t alias_end = record.data_offset;
            if (!read_name(message.first(cursor), alias_end, alias, true) || alias_end != cursor) {
                return std::nullopt;
            }
            answer.alias = alias.view();
        }
        answers.push_back(std::move(answer));
    }
    if (cursor != message.size()) {
        return std::nullopt;
    }

    // Follow only the requested owner's CNAME chain. Ignore unrelated A records.
    AnswerSet result;
    std::string_view owner = expected_name;
    for (unsigned hop = 0; hop <= 16; ++hop) {
        std::string_view alias;
        for (const AnswerRecord& answer : answers) {
            if (answer.owner != owner) {
                continue;
            }
            result.ttl = std::min(result.ttl, answer.ttl);
            if (!answer.alias.empty()) {
                if (!alias.empty() && alias != answer.alias) {
                    return std::nullopt;
                }
                alias = answer.alias;
            } else if (result.count == result.addresses.size()) {
                result.truncated = true;
            } else {
                result.addresses[result.count++] = answer.address;
            }
        }
        if (alias.empty()) {
            // NODATA (NOERROR, no A record): answer empty instead of falling back
            // to the ISP resolver, which could return a poisoned address.
            if (result.count == 0) {
                result.ttl = 60u;
                return result;
            }
            result.ttl = std::clamp(result.ttl, 60u, 3600u);
            return result;
        }
        if (result.count != 0) {
            return std::nullopt;
        }
        owner = alias;
    }
    return std::nullopt;
}

bool has_dns_content_type(HINTERNET request, DWORD& error) noexcept {
    wchar_t buffer[128]{};
    DWORD size = sizeof(buffer);
    if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_CONTENT_TYPE, WINHTTP_HEADER_NAME_BY_INDEX,
                            buffer, &size, WINHTTP_NO_HEADER_INDEX)) {
        error = GetLastError();
        return false;
    }
    std::wstring_view type(buffer, std::find(std::begin(buffer), std::end(buffer), L'\0'));
    type = type.substr(0, type.find(L';'));
    const auto first = type.find_first_not_of(L" \t");
    if (first == std::wstring_view::npos) {
        return false;
    }
    type = type.substr(first, type.find_last_not_of(L" \t") - first + 1);
    constexpr std::wstring_view expected = L"application/dns-message";
    return type.size() == expected.size() &&
           CompareStringOrdinal(type.data(), static_cast<int>(type.size()), expected.data(),
                                static_cast<int>(expected.size()), TRUE) == CSTR_EQUAL;
}

struct WorkItem {
    Question question;
    std::vector<uint8_t> packet;
    WINDIVERT_ADDRESS address{};
    std::size_t udp_offset{0};
    TimePoint deadline{};
};

struct CacheEntry {
    AnswerSet answers;
    TimePoint expires_at;
};

// A raw IPv6 packet has no ScopeId field. Windows scopes inbound link-local
// addresses by the injection interface. Only recover a missing index if unique.
// The address table is cached so packet handling never queries it per packet.
class Ipv6ScopeCache {
public:
    DWORD find(const uint8_t* source, UINT32& index) noexcept {
        std::lock_guard lock(mutex_);
        const auto now = SteadyClock::now();
        if (!refreshed_at_ || now - *refreshed_at_ >= kRefreshInterval) {
            refreshed_at_ = now;
            refresh_error_ = refresh();
        }
        if (refresh_error_ != NO_ERROR) {
            return refresh_error_;
        }
        UINT32 found = 0;
        for (const Entry& entry : entries_) {
            if (std::memcmp(entry.address.data(), source, entry.address.size()) == 0) {
                if (found && found != entry.index) {
                    return ERROR_DUP_NAME;
                }
                found = entry.index;
            }
        }
        index = found;
        return found ? NO_ERROR : ERROR_NOT_FOUND;
    }

private:
    static constexpr auto kRefreshInterval = std::chrono::seconds(3);

    struct Entry {
        std::array<uint8_t, 16> address{};
        UINT32 index{0};
    };

    DWORD refresh() noexcept {
        entries_.clear();
        PMIB_UNICASTIPADDRESS_TABLE table = nullptr;
        const DWORD error = GetUnicastIpAddressTable(AF_INET6, &table);
        if (error != NO_ERROR) {
            return error;
        }
        const std::unique_ptr<MIB_UNICASTIPADDRESS_TABLE, decltype(&FreeMibTable)> rows(table, FreeMibTable);
        try {
            entries_.reserve(table->NumEntries);
        } catch (const std::bad_alloc&) {
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        for (ULONG i = 0; i < table->NumEntries; ++i) {
            Entry entry;
            std::memcpy(entry.address.data(), &table->Table[i].Address.Ipv6.sin6_addr, entry.address.size());
            entry.index = table->Table[i].InterfaceIndex;
            entries_.push_back(entry); // Capacity reserved above.
        }
        return NO_ERROR;
    }

    std::mutex mutex_;
    std::vector<Entry> entries_;
    std::optional<TimePoint> refreshed_at_;
    DWORD refresh_error_{NO_ERROR};
};

bool send_response(EngineLog& log, Ipv6ScopeCache& scopes, const DnsFixer::SendPacket& send_packet,
                   Bytes original,
                   const WINDIVERT_ADDRESS& original_address, std::size_t udp_offset,
                   const Question& question, const AnswerSet& answers) {
    std::array<uint8_t, kIpv6HeaderSize + kUdpHeaderSize + kMaxDnsResponse> packet{};
    const bool ipv6 = (original[0] >> 4) == 6;
    const std::size_t ip_size = ipv6 ? kIpv6HeaderSize : kIpv4HeaderSize;
    uint8_t* udp = packet.data() + ip_size;
    uint8_t* dns = udp + kUdpHeaderSize;
    const uint8_t* query = original.data() + udp_offset + kUdpHeaderSize;
    const std::size_t count = std::min(answers.count, (kMaxDnsResponse - question.end) / kARecordSize);
    uint16_t flags = kQr | kRa | (read_u16(query + 2) & kRd);
    if (count < answers.count || answers.truncated) {
        flags |= kTc;
    }
    write_u16(dns, read_u16(query));
    write_u16(dns + 2, flags);
    write_u16(dns + 4, 1);
    write_u16(dns + 6, static_cast<uint16_t>(count));
    std::memcpy(dns + kHeaderSize, query + kHeaderSize, question.end - kHeaderSize);

    uint8_t* rr = dns + question.end;
    for (std::size_t i = 0; i < count; ++i, rr += kARecordSize) {
        write_u16(rr, 0xc00c); // Compressed owner points to the copied question name.
        write_u16(rr + 2, kTypeA);
        write_u16(rr + 4, kClassIn);
        write_u32(rr + 6, answers.ttl);
        write_u16(rr + 10, 4);
        std::memcpy(rr + 12, answers.addresses[i].data(), answers.addresses[i].size());
    }

    const auto udp_size = static_cast<uint16_t>(kUdpHeaderSize + question.end + count * kARecordSize);
    const auto packet_size = static_cast<uint32_t>(ip_size + udp_size);
    write_u16(udp, read_u16(original.data() + udp_offset + 2));
    write_u16(udp + 2, read_u16(original.data() + udp_offset));
    write_u16(udp + 4, udp_size);

    // Use a fresh IP header so source options and extension headers are not replayed backwards.
    const uint8_t protocol = static_cast<uint8_t>(Protocol::Udp);
    if (ipv6) {
        packet[0] = 0x60;
        write_u16(packet.data() + 4, udp_size);
        packet[6] = protocol;
        packet[7] = 64;
        std::memcpy(packet.data() + 8, original.data() + 24, 16);
        std::memcpy(packet.data() + 24, original.data() + 8, 16);
    } else {
        packet[0] = 0x45;
        write_u16(packet.data() + 2, static_cast<uint16_t>(packet_size));
        write_u16(packet.data() + 6, 0x4000); // IPv4 atomic datagram.
        packet[8] = 64;
        packet[9] = protocol;
        std::memcpy(packet.data() + 12, original.data() + 16, 4);
        std::memcpy(packet.data() + 16, original.data() + 12, 4);
    }

    WINDIVERT_ADDRESS inbound = original_address;
    inbound.Outbound = 0;
    inbound.Impostor = 0; // This is a newly synthesized reply.
    if (ipv6 && inbound.Network.IfIdx == 0 && original[24] == 0xfe && (original[25] & 0xc0) == 0x80) {
        const DWORD error = scopes.find(original.data() + 8, inbound.Network.IfIdx);
        if (error != NO_ERROR) {
            log.write("dns reply scope_error={} if_idx=0", error);
            return false;
        }
    }
    inbound.IPChecksum = 0;
    inbound.UDPChecksum = 0;
    inbound.TCPChecksum = 0;
    if (!WinDivertHelperCalcChecksums(packet.data(), packet_size, &inbound, 0)) {
        log.write("dns reply checksum_failed if_idx={}", inbound.Network.IfIdx);
        return false;
    }
    if (!send_packet(packet.data(), packet_size, &inbound)) {
        log.write("dns reply injection_failed win32_error={} if_idx={} sub_if_idx={}",
                  GetLastError(), inbound.Network.IfIdx, inbound.Network.SubIfIdx);
        return false;
    }
    return true;
}

} // namespace

struct DnsFixer::State {
    State(bool initial_enabled, EngineLog& logger) : log(logger), enabled(initial_enabled) {}

    [[nodiscard]] bool active() const noexcept {
        return !stopping.load(std::memory_order_acquire) && enabled.load(std::memory_order_acquire);
    }

    [[nodiscard]] bool should_resolve(TimePoint deadline) const noexcept {
        return active() && SteadyClock::now() < deadline;
    }

    std::optional<AnswerSet> resolve(HINTERNET session, std::string_view name, TimePoint deadline) const {
        std::array<uint8_t, kHeaderSize + kMaxNameSize + kQuestionTailSize> query{};
        write_u16(query.data() + 2, kRd);
        write_u16(query.data() + 4, 1);
        std::memcpy(query.data() + kHeaderSize, name.data(), name.size());
        write_u16(query.data() + kHeaderSize + name.size(), kTypeA);
        write_u16(query.data() + kHeaderSize + name.size() + 2, kClassIn);
        const auto query_size = static_cast<DWORD>(kHeaderSize + name.size() + kQuestionTailSize);
        constexpr wchar_t headers[] =
            L"Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n";

        for (const auto resolver : kResolvers) {
            if (!should_resolve(deadline)) {
                break;
            }
            wchar_t ip[16]{};
            std::copy(resolver.begin(), resolver.end(), ip);
            InternetHandle connection(WinHttpConnect(session, ip, INTERNET_DEFAULT_HTTPS_PORT, 0),
                                      WinHttpCloseHandle);
            if (!connection) {
                log.write("doh resolver={} stage=connect winhttp_error={}", resolver, GetLastError());
                continue;
            }
            InternetHandle request(WinHttpOpenRequest(connection.get(), L"POST", L"/dns-query", nullptr,
                                                      WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                                      WINHTTP_FLAG_SECURE), WinHttpCloseHandle);
            DWORD disabled = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES |
                             WINHTTP_DISABLE_AUTHENTICATION;
            if (!request || !WinHttpSetOption(request.get(), WINHTTP_OPTION_DISABLE_FEATURE,
                                              &disabled, sizeof(disabled)) ||
                !WinHttpSendRequest(request.get(), headers, static_cast<DWORD>(-1),
                                    query.data(), query_size, query_size, 0)) {
                log.write("doh resolver={} stage=request winhttp_error={}", resolver, GetLastError());
                continue;
            }
            if (!should_resolve(deadline)) {
                if (SteadyClock::now() >= deadline) {
                    log.write("doh resolver={} stage=deadline winhttp_error=0", resolver);
                }
                break;
            }
            if (!WinHttpReceiveResponse(request.get(), nullptr)) {
                log.write("doh resolver={} stage=receive winhttp_error={}", resolver, GetLastError());
                continue;
            }

            DWORD status = 0;
            DWORD size = sizeof(status);
            if (!WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                     WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX)) {
                log.write("doh resolver={} stage=status winhttp_error={}", resolver, GetLastError());
                continue;
            }
            DWORD header_error = ERROR_SUCCESS;
            if (status != HTTP_STATUS_OK || !has_dns_content_type(request.get(), header_error)) {
                log.write("doh resolver={} stage=headers http_status={} winhttp_error={}",
                          resolver, status, header_error);
                continue;
            }
            std::vector<uint8_t> body(kMaxDohBody + 1);
            std::size_t used = 0;
            while (should_resolve(deadline) && used <= kMaxDohBody) {
                const auto capacity = static_cast<DWORD>(std::min<std::size_t>(4096, body.size() - used));
                DWORD received = 0;
                if (!WinHttpReadData(request.get(), body.data() + used, capacity, &received)) {
                    log.write("doh resolver={} stage=read winhttp_error={}", resolver, GetLastError());
                    break;
                }
                if (received == 0) {
                    if (auto answers = parse_doh_response(Bytes(body.data(), used), name)) {
                        return answers;
                    }
                    log.write("doh resolver={} stage=invalid_dns_message winhttp_error=0", resolver);
                    break;
                }
                used += received;
            }
            if (used > kMaxDohBody) {
                log.write("doh resolver={} stage=oversize winhttp_error=0", resolver);
            }
            if (SteadyClock::now() >= deadline) {
                log.write("doh resolver={} stage=deadline winhttp_error=0", resolver);
            }
        }
        return std::nullopt;
    }

    std::optional<AnswerSet> get_answers(const WorkItem& item, InternetHandle& session, bool& cache_hit) {
        std::string name(item.question.name.view());
        const auto now = SteadyClock::now();
        const auto cached = cache.find(name);
        if (cached != cache.end()) {
            if (cached->second.expires_at > now) {
                cache_hits.fetch_add(1, std::memory_order_relaxed);
                cache_hit = true;
                AnswerSet answers = cached->second.answers;
                answers.ttl = static_cast<uint32_t>(
                    std::chrono::ceil<std::chrono::seconds>(cached->second.expires_at - now).count());
                return answers;
            }
            cache.erase(cached);
        }

        if (!session) {
            session.reset(WinHttpOpen(L"SDPI DNS", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                      WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
            if (!session) {
                log.write("doh resolver=all stage=open winhttp_error={}", GetLastError());
            } else if (!WinHttpSetTimeouts(session.get(), kDohIoTimeoutMs, kDohIoTimeoutMs,
                                               kDohIoTimeoutMs, kDohIoTimeoutMs)) {
                log.write("doh resolver=all stage=timeouts winhttp_error={}", GetLastError());
                session.reset();
            }
        }
        auto answers = session ? resolve(session.get(), name, item.deadline) : std::nullopt;
        if (answers) {
            if (cache.size() >= kMaxCacheEntries) {
                cache.erase(cache.begin());
            }
            cache.emplace(std::move(name), CacheEntry{
                *answers, SteadyClock::now() + std::chrono::seconds(answers->ttl)});
        } else if (active()) {
            doh_failures.fetch_add(1, std::memory_order_relaxed);
        }
        return answers;
    }

    void worker_loop() {
        InternetHandle session(nullptr, WinHttpCloseHandle);
        for (;;) {
            WorkItem item;
            {
                std::unique_lock lock(queue_mutex);
                ready.wait(lock, [this] { return stopping.load(std::memory_order_acquire) || !queue.empty(); });
                if (queue.empty()) {
                    return;
                }
                item = std::move(queue.front());
                queue.pop_front();
            }

            std::string_view action = "passthrough";
            try {
                if (should_resolve(item.deadline)) {
                    bool cached = false;
                    const auto answers = get_answers(item, session, cached);
                    if (answers && should_resolve(item.deadline) &&
                        send_response(log, scopes, send_packet, item.packet, item.address,
                                      item.udp_offset, item.question, *answers)) {
                        queries_fixed.fetch_add(1, std::memory_order_relaxed);
                        log_query(log, item.question, item.address, item.packet, item.udp_offset,
                                  cached ? "cached" : "answered");
                        continue;
                    }
                    if (!answers && active()) {
                        action = "doh-fail";
                    }
                }
            } catch (const std::bad_alloc&) {
                // The original datagram is still available for reinjection.
            }
            const bool sent =
                send_packet(item.packet.data(), static_cast<uint32_t>(item.packet.size()), &item.address);
            const DWORD send_error = sent ? ERROR_SUCCESS : GetLastError();
            // Stay silent once the fix is disabled; only Discord queries are ever queued.
            if (enabled.load(std::memory_order_acquire)) {
                if (sent) {
                    log_query(log, item.question, item.address, item.packet, item.udp_offset, action);
                } else {
                    log_query(log, item.question, item.address, item.packet, item.udp_offset,
                              action == "doh-fail" ? "doh-fail-dropped" : "dropped");
                    log.write("dns reinject_failed win32_error={} if_idx={}", send_error,
                              item.address.Network.IfIdx);
                }
            }
        }
    }

    EngineLog& log;
    std::atomic<bool> enabled;
    std::atomic<bool> stopping{true};
    std::atomic<uint64_t> queries_seen{0};
    std::atomic<uint64_t> queries_fixed{0};
    std::atomic<uint64_t> doh_failures{0};
    std::atomic<uint64_t> cache_hits{0};
    std::atomic<uint64_t> non_discord_queries{0};
    Ipv6ScopeCache scopes;

    std::mutex queue_mutex;
    std::condition_variable ready;
    std::deque<WorkItem> queue;
    std::unordered_map<std::string, CacheEntry> cache; // Owned by the worker while running.
    SendPacket send_packet;
    std::thread worker;
};

DnsFixer::DnsFixer(bool enabled, EngineLog& log) : state_(std::make_unique<State>(enabled, log)) {}

DnsFixer::~DnsFixer() {
    stop();
}

void DnsFixer::start(SendPacket send_packet) {
    state_->send_packet = std::move(send_packet);
    state_->stopping.store(false, std::memory_order_release);
    state_->worker = std::thread(&State::worker_loop, state_.get());
}

void DnsFixer::stop() {
    {
        std::lock_guard lock(state_->queue_mutex);
        state_->stopping.store(true, std::memory_order_release);
    }
    state_->ready.notify_one();
    const bool was_running = state_->worker.joinable();
    if (was_running) {
        state_->worker.join();
    }
    state_->cache.clear();
    if (was_running && state_->enabled.load(std::memory_order_acquire)) {
        // Aggregates only: names of non-Discord queries are never logged.
        state_->log.write("dns summary queries_seen={} queries_fixed={} non_discord_passthrough={} "
                          "doh_failures={} cache_hits={}",
                          state_->queries_seen.load(std::memory_order_relaxed),
                          state_->queries_fixed.load(std::memory_order_relaxed),
                          state_->non_discord_queries.load(std::memory_order_relaxed),
                          state_->doh_failures.load(std::memory_order_relaxed),
                          state_->cache_hits.load(std::memory_order_relaxed));
    }
}

void DnsFixer::set_enabled(bool enabled) noexcept {
    state_->enabled.store(enabled, std::memory_order_release);
}

bool DnsFixer::enabled() const noexcept {
    return state_->enabled.load(std::memory_order_acquire);
}

bool DnsFixer::try_handle(const uint8_t* packet, uint32_t packet_len,
                         const void* windivert_addr) noexcept {
    if (!state_->active()) {
        return false;
    }
    const Bytes original(packet, packet_len);
    const auto offset = find_udp_header(original);
    Question question;
    if (!offset || !parse_query(original.subspan(*offset + kUdpHeaderSize), question)) {
        return false;
    }
    const auto& address = *static_cast<const WINDIVERT_ADDRESS*>(windivert_addr);
    state_->queries_seen.fetch_add(1, std::memory_order_relaxed);
    if (std::none_of(std::begin(kDiscordDomains), std::end(kDiscordDomains),
                     [&](std::string_view domain) { return matches_domain(question.name.view(), domain); })) {
        // Privacy: never log names of non-Discord queries, only count them.
        state_->non_discord_queries.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    // Discord-matched only. The caller reinjects the original on a false result.
    const auto passthrough = [&]() {
        if (state_->active()) {
            log_query(state_->log, question, address, original, *offset, "passthrough");
        }
        return false;
    };

    if (question.type != kTypeA) {
        if (state_->active() && send_response(state_->log, state_->scopes, state_->send_packet, original,
                                              address, *offset, question, AnswerSet{})) {
            state_->queries_fixed.fetch_add(1, std::memory_order_relaxed);
            log_query(state_->log, question, address, original, *offset, "answered");
            return true;
        }
        return passthrough();
    }

    try {
        std::lock_guard lock(state_->queue_mutex);
        if (!state_->active() || state_->queue.size() >= kMaxQueue) {
            return passthrough();
        }
        state_->queue.push_back(WorkItem{question, {original.begin(), original.end()}, address,
                                         *offset, SteadyClock::now() + kQueryTimeout});
    } catch (const std::bad_alloc&) {
        return passthrough();
    }
    state_->ready.notify_one();
    return true;
}

void DnsFixer::populate_stats(EngineStatsSnapshot& stats) const noexcept {
    stats.dns_queries_seen = state_->queries_seen.load(std::memory_order_relaxed);
    stats.dns_queries_fixed = state_->queries_fixed.load(std::memory_order_relaxed);
    stats.dns_doh_failures = state_->doh_failures.load(std::memory_order_relaxed);
    stats.dns_cache_hits = state_->cache_hits.load(std::memory_order_relaxed);
}

} // namespace discorddpi
