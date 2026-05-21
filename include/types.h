#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <unordered_map>
#include <vector>

constexpr std::uint32_t kPcapMagicNumber = 0xa1b2c3d4U;
constexpr std::uint16_t kPcapVersionMajor = 2;
constexpr std::uint16_t kPcapVersionMinor = 4;
constexpr std::uint32_t kPcapDefaultSnapLen = 65535U;
constexpr std::uint32_t kPcapLinkTypeEthernet = 1U;
constexpr std::uint32_t kPcapMaxPacketSize = 16U * 1024U * 1024U;

struct PcapGlobalHeader {
    std::uint32_t magic_number = 0;
    std::uint16_t version_major = 0;
    std::uint16_t version_minor = 0;
    std::int32_t thiszone = 0;
    std::uint32_t sigfigs = 0;
    std::uint32_t snaplen = 0;
    std::uint32_t network = 0;
};

struct PcapPacketHeader {
    std::uint32_t ts_sec = 0;
    std::uint32_t ts_usec = 0;
    std::uint32_t incl_len = 0;
    std::uint32_t orig_len = 0;
};

struct RawPacket {
    PcapPacketHeader header;
    std::vector<std::uint8_t> data;
};

struct FiveTuple {
    std::uint32_t src_ip = 0;
    std::uint32_t dst_ip = 0;
    std::uint16_t src_port = 0;
    std::uint16_t dst_port = 0;
    std::uint8_t protocol = 0;
};

bool operator==(const FiveTuple& lhs, const FiveTuple& rhs) noexcept;
bool operator!=(const FiveTuple& lhs, const FiveTuple& rhs) noexcept;

struct ParsedPacket {
    bool valid = false;
    bool has_ipv4 = false;
    bool has_tcp = false;
    bool has_udp = false;
    FiveTuple tuple;
    const std::uint8_t* payload = nullptr;
    std::size_t payload_length = 0;
};

enum class AppType {
    UNKNOWN,
    HTTP,
    HTTPS,
    DNS,
    GOOGLE,
    YOUTUBE,
    FACEBOOK,
    GITHUB,
    TIKTOK,
    INSTAGRAM,
    TWITTER,
    NETFLIX
};

struct Flow {
    FiveTuple tuple;
    AppType app_type = AppType::UNKNOWN;
    std::string domain;
    bool blocked = false;
    std::uint64_t packets = 0;
    std::uint64_t bytes = 0;
};

struct PacketStats {
    std::uint64_t total_packets = 0;
    std::uint64_t total_bytes = 0;
    std::uint64_t tcp_packets = 0;
    std::uint64_t udp_packets = 0;
    std::uint64_t forwarded_packets = 0;
    std::uint64_t dropped_packets = 0;
};

struct ApplicationStats {
    std::unordered_map<AppType, std::uint64_t> application_counts;
    std::unordered_map<std::string, AppType> detected_domains;
};

PcapGlobalHeader makeDefaultPcapGlobalHeader();
bool isSupportedPcapGlobalHeader(const PcapGlobalHeader& header, std::string* error = nullptr);
std::string ipToString(std::uint32_t ip);
bool parseIPv4Address(const std::string& value, std::uint32_t& out);
std::string appTypeToString(AppType app_type);
AppType appTypeFromString(const std::string& value);
bool tryAppTypeFromString(const std::string& value, AppType& out);
AppType domainToAppType(const std::string& domain);
AppType sniToAppType(const std::string& domain);
AppType portsToAppType(std::uint16_t src_port, std::uint16_t dst_port);

namespace std {
template <>
struct hash<FiveTuple> {
    std::size_t operator()(const FiveTuple& tuple) const noexcept;
};
}
