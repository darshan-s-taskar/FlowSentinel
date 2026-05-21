#include "packet_parser.h"

namespace {

constexpr std::size_t kEthernetHeaderLength = 14;
constexpr std::uint16_t kEtherTypeIPv4 = 0x0800;
constexpr std::uint8_t kIPv4Version = 4;
constexpr std::uint8_t kProtocolTcp = 6;
constexpr std::uint8_t kProtocolUdp = 17;
constexpr std::size_t kMinIPv4HeaderLength = 20;
constexpr std::size_t kMinTcpHeaderLength = 20;
constexpr std::size_t kUdpHeaderLength = 8;
constexpr std::uint16_t kIPv4MoreFragmentsFlag = 0x2000;
constexpr std::uint16_t kIPv4FragmentOffsetMask = 0x1fff;
constexpr std::uint16_t kPortHttp = 80;
constexpr std::uint16_t kPortHttps = 443;
constexpr std::uint16_t kPortDns = 53;

std::uint16_t readBigEndian16(const std::uint8_t* data) {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(data[0]) << 8U) |
        static_cast<std::uint16_t>(data[1]));
}

std::uint32_t readBigEndian32(const std::uint8_t* data) {
    return (static_cast<std::uint32_t>(data[0]) << 24U) |
        (static_cast<std::uint32_t>(data[1]) << 16U) |
        (static_cast<std::uint32_t>(data[2]) << 8U) |
        static_cast<std::uint32_t>(data[3]);
}

bool isFragmentedIPv4(std::uint16_t flags_and_offset) {
    return (flags_and_offset & kIPv4MoreFragmentsFlag) != 0 ||
        (flags_and_offset & kIPv4FragmentOffsetMask) != 0;
}

} // namespace

ParsedPacket PacketParser::parse(const RawPacket& packet) const {
    ParsedPacket parsed;

    if (packet.data.size() < kEthernetHeaderLength) {
        return parsed;
    }

    const auto* frame = packet.data.data();
    const std::uint16_t ether_type = readBigEndian16(frame + 12);
    if (ether_type != kEtherTypeIPv4) {
        return parsed;
    }

    parsed.has_ipv4 = true;

    const std::size_t ip_offset = kEthernetHeaderLength;
    if (packet.data.size() < ip_offset + kMinIPv4HeaderLength) {
        return parsed;
    }

    const auto* ip = frame + ip_offset;
    const std::uint8_t version = static_cast<std::uint8_t>(ip[0] >> 4U);
    const std::size_t ip_header_length = static_cast<std::size_t>(ip[0] & 0x0fU) * 4U;
    if (version != kIPv4Version || ip_header_length < kMinIPv4HeaderLength) {
        return ParsedPacket{};
    }

    if (packet.data.size() < ip_offset + ip_header_length) {
        return parsed;
    }

    const std::uint16_t ip_total_length = readBigEndian16(ip + 2);
    if (ip_total_length < ip_header_length) {
        return parsed;
    }

    if (packet.data.size() < ip_offset + ip_total_length) {
        return parsed;
    }

    const std::uint16_t flags_and_offset = readBigEndian16(ip + 6);
    if (isFragmentedIPv4(flags_and_offset)) {
        return parsed;
    }

    const std::uint8_t protocol = ip[9];
    const std::size_t transport_offset = ip_offset + ip_header_length;
    const std::size_t ip_end_offset = ip_offset + ip_total_length;

    parsed.tuple.src_ip = readBigEndian32(ip + 12);
    parsed.tuple.dst_ip = readBigEndian32(ip + 16);
    parsed.tuple.protocol = protocol;

    if (protocol == kProtocolTcp) {
        if (ip_end_offset < transport_offset + kMinTcpHeaderLength) {
            return parsed;
        }

        const auto* tcp = frame + transport_offset;
        const std::size_t tcp_header_length = static_cast<std::size_t>(tcp[12] >> 4U) * 4U;
        if (tcp_header_length < kMinTcpHeaderLength ||
            ip_end_offset < transport_offset + tcp_header_length) {
            return parsed;
        }

        parsed.has_tcp = true;
        parsed.tuple.src_port = readBigEndian16(tcp);
        parsed.tuple.dst_port = readBigEndian16(tcp + 2);
        parsed.payload = frame + transport_offset + tcp_header_length;
        parsed.payload_length = ip_end_offset - transport_offset - tcp_header_length;
        parsed.valid = true;
        return parsed;
    }

    if (protocol == kProtocolUdp) {
        if (ip_end_offset < transport_offset + kUdpHeaderLength) {
            return parsed;
        }

        const auto* udp = frame + transport_offset;
        const std::uint16_t udp_length = readBigEndian16(udp + 4);
        if (udp_length < kUdpHeaderLength ||
            ip_end_offset < transport_offset + udp_length) {
            return parsed;
        }

        parsed.has_udp = true;
        parsed.tuple.src_port = readBigEndian16(udp);
        parsed.tuple.dst_port = readBigEndian16(udp + 2);
        parsed.payload = frame + transport_offset + kUdpHeaderLength;
        parsed.payload_length = udp_length - kUdpHeaderLength;
        parsed.valid = true;
        return parsed;
    }

    return parsed;
}

AppType PacketParser::classifyByPort(const ParsedPacket& packet) const {
    if (!packet.valid) {
        return AppType::UNKNOWN;
    }

    if (packet.tuple.src_port == kPortDns || packet.tuple.dst_port == kPortDns) {
        return AppType::DNS;
    }

    if (packet.tuple.src_port == kPortHttp || packet.tuple.dst_port == kPortHttp) {
        return AppType::HTTP;
    }

    if (packet.tuple.src_port == kPortHttps || packet.tuple.dst_port == kPortHttps) {
        return AppType::HTTPS;
    }

    return AppType::UNKNOWN;
}
