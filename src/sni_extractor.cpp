#include "sni_extractor.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <string_view>

namespace {

constexpr std::uint8_t kTlsHandshakeRecord = 0x16;
constexpr std::uint8_t kTlsClientHello = 0x01;
constexpr std::uint16_t kSniExtensionType = 0x0000;
constexpr std::uint8_t kHostNameType = 0x00;

bool hasBytes(std::size_t length, std::size_t offset, std::size_t count) {
    return offset <= length && count <= length - offset;
}

std::uint16_t readU16(const std::uint8_t* payload, std::size_t offset) {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(payload[offset]) << 8U) |
        static_cast<std::uint16_t>(payload[offset + 1]));
}

std::uint32_t readU24(const std::uint8_t* payload, std::size_t offset) {
    return (static_cast<std::uint32_t>(payload[offset]) << 16U) |
        (static_cast<std::uint32_t>(payload[offset + 1]) << 8U) |
        static_cast<std::uint32_t>(payload[offset + 2]);
}

bool startsWithMethod(std::string_view request) {
    constexpr std::array<std::string_view, 7> methods{
        "GET ",
        "POST ",
        "PUT ",
        "DELETE ",
        "HEAD ",
        "OPTIONS ",
        "PATCH ",
    };

    return std::any_of(methods.begin(), methods.end(), [request](std::string_view method) {
        return request.size() >= method.size() && request.substr(0, method.size()) == method;
    });
}

bool startsWithHostHeader(std::string_view line) {
    constexpr std::string_view host = "host:";
    if (line.size() < host.size()) {
        return false;
    }

    for (std::size_t i = 0; i < host.size(); ++i) {
        const auto lhs = static_cast<unsigned char>(line[i]);
        const auto rhs = static_cast<unsigned char>(host[i]);
        if (std::tolower(lhs) != std::tolower(rhs)) {
            return false;
        }
    }

    return true;
}

std::string trimHeaderValue(std::string_view value) {
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
        value.remove_prefix(1);
    }

    while (!value.empty() &&
        (value.back() == ' ' || value.back() == '\t' || value.back() == '\r' || value.back() == '\n')) {
        value.remove_suffix(1);
    }

    return std::string(value);
}

} // namespace

std::optional<std::string> SNIExtractor::extract(const std::uint8_t* payload, std::size_t length) const {
    if (payload == nullptr || length < 5) {
        return std::nullopt;
    }

    if (payload[0] != kTlsHandshakeRecord) {
        return std::nullopt;
    }

    const std::uint16_t record_length = readU16(payload, 3);
    const std::size_t record_start = 5;
    if (!hasBytes(length, record_start, record_length)) {
        return std::nullopt;
    }

    const std::size_t record_end = record_start + record_length;
    std::size_t offset = record_start;

    if (!hasBytes(record_end, offset, 4) || payload[offset] != kTlsClientHello) {
        return std::nullopt;
    }

    const std::uint32_t handshake_length = readU24(payload, offset + 1);
    offset += 4;
    if (!hasBytes(record_end, offset, handshake_length)) {
        return std::nullopt;
    }

    const std::size_t handshake_end = offset + handshake_length;

    if (!hasBytes(handshake_end, offset, 2 + 32 + 1)) {
        return std::nullopt;
    }

    offset += 2;
    offset += 32;

    const std::uint8_t session_id_length = payload[offset];
    offset += 1;
    if (!hasBytes(handshake_end, offset, session_id_length)) {
        return std::nullopt;
    }
    offset += session_id_length;

    if (!hasBytes(handshake_end, offset, 2)) {
        return std::nullopt;
    }

    const std::uint16_t cipher_suites_length = readU16(payload, offset);
    offset += 2;
    if (cipher_suites_length % 2U != 0 || !hasBytes(handshake_end, offset, cipher_suites_length)) {
        return std::nullopt;
    }
    offset += cipher_suites_length;

    if (!hasBytes(handshake_end, offset, 1)) {
        return std::nullopt;
    }

    const std::uint8_t compression_methods_length = payload[offset];
    offset += 1;
    if (!hasBytes(handshake_end, offset, compression_methods_length)) {
        return std::nullopt;
    }
    offset += compression_methods_length;

    if (offset == handshake_end) {
        return std::nullopt;
    }

    if (!hasBytes(handshake_end, offset, 2)) {
        return std::nullopt;
    }

    const std::uint16_t extensions_length = readU16(payload, offset);
    offset += 2;
    if (!hasBytes(handshake_end, offset, extensions_length)) {
        return std::nullopt;
    }

    const std::size_t extensions_end = offset + extensions_length;
    while (offset < extensions_end) {
        if (!hasBytes(extensions_end, offset, 4)) {
            return std::nullopt;
        }

        const std::uint16_t extension_type = readU16(payload, offset);
        const std::uint16_t extension_length = readU16(payload, offset + 2);
        offset += 4;

        if (!hasBytes(extensions_end, offset, extension_length)) {
            return std::nullopt;
        }

        if (extension_type != kSniExtensionType) {
            offset += extension_length;
            continue;
        }

        const std::size_t sni_end = offset + extension_length;
        if (!hasBytes(sni_end, offset, 2)) {
            return std::nullopt;
        }

        const std::uint16_t server_name_list_length = readU16(payload, offset);
        offset += 2;
        if (!hasBytes(sni_end, offset, server_name_list_length)) {
            return std::nullopt;
        }

        const std::size_t server_name_list_end = offset + server_name_list_length;
        while (offset < server_name_list_end) {
            if (!hasBytes(server_name_list_end, offset, 3)) {
                return std::nullopt;
            }

            const std::uint8_t name_type = payload[offset];
            const std::uint16_t name_length = readU16(payload, offset + 1);
            offset += 3;

            if (!hasBytes(server_name_list_end, offset, name_length)) {
                return std::nullopt;
            }

            if (name_type == kHostNameType && name_length > 0) {
                return std::string(
                    reinterpret_cast<const char*>(payload + offset),
                    static_cast<std::size_t>(name_length));
            }

            offset += name_length;
        }

        return std::nullopt;
    }

    return std::nullopt;
}

std::optional<std::string> HTTPHostExtractor::extract(const std::uint8_t* payload, std::size_t length) const {
    if (payload == nullptr || length == 0) {
        return std::nullopt;
    }

    const std::string_view request(reinterpret_cast<const char*>(payload), length);
    if (!startsWithMethod(request)) {
        return std::nullopt;
    }

    std::size_t line_start = 0;
    while (line_start < request.size()) {
        const std::size_t line_end = request.find('\n', line_start);
        const std::size_t bounded_line_end = line_end == std::string_view::npos ? request.size() : line_end + 1;
        std::string_view line = request.substr(line_start, bounded_line_end - line_start);

        if (line == "\r\n" || line == "\n") {
            break;
        }

        if (startsWithHostHeader(line)) {
            std::string host = trimHeaderValue(line.substr(5));
            if (!host.empty()) {
                return host;
            }
            return std::nullopt;
        }

        if (line_end == std::string_view::npos) {
            break;
        }
        line_start = line_end + 1;
    }

    return std::nullopt;
}
