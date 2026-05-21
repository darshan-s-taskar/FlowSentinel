#include "types.h"

#include <algorithm>
#include <cctype>
#include <sstream>
#include <string>

namespace {

std::string lowerCopy(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return value;
}

std::string normalizedAppName(std::string value) {
    std::string normalized;
    normalized.reserve(value.size());

    for (unsigned char ch : value) {
        if (std::isalnum(ch)) {
            normalized.push_back(static_cast<char>(std::tolower(ch)));
        }
    }

    return normalized;
}

bool containsToken(const std::string& value, const std::string& token) {
    return value.find(token) != std::string::npos;
}

bool domainEqualsOrEndsWith(const std::string& domain, const std::string& suffix) {
    return domain == suffix ||
        (domain.size() > suffix.size() &&
            domain.compare(domain.size() - suffix.size(), suffix.size(), suffix) == 0 &&
            domain[domain.size() - suffix.size() - 1U] == '.');
}

void hashCombine(std::size_t& seed, std::size_t value) noexcept {
    seed ^= value + 0x9e3779b9U + (seed << 6U) + (seed >> 2U);
}

} // namespace

bool operator==(const FiveTuple& lhs, const FiveTuple& rhs) noexcept {
    return lhs.src_ip == rhs.src_ip &&
        lhs.dst_ip == rhs.dst_ip &&
        lhs.src_port == rhs.src_port &&
        lhs.dst_port == rhs.dst_port &&
        lhs.protocol == rhs.protocol;
}

bool operator!=(const FiveTuple& lhs, const FiveTuple& rhs) noexcept {
    return !(lhs == rhs);
}

PcapGlobalHeader makeDefaultPcapGlobalHeader() {
    PcapGlobalHeader header;
    header.magic_number = kPcapMagicNumber;
    header.version_major = kPcapVersionMajor;
    header.version_minor = kPcapVersionMinor;
    header.thiszone = 0;
    header.sigfigs = 0;
    header.snaplen = kPcapDefaultSnapLen;
    header.network = kPcapLinkTypeEthernet;
    return header;
}

bool isSupportedPcapGlobalHeader(const PcapGlobalHeader& header, std::string* error) {
    auto fail = [error](const std::string& message) {
        if (error != nullptr) {
            *error = message;
        }
        return false;
    };

    if (header.magic_number != kPcapMagicNumber) {
        return fail("Unsupported PCAP magic number.");
    }

    if (header.version_major != kPcapVersionMajor || header.version_minor != kPcapVersionMinor) {
        return fail("Unsupported PCAP version.");
    }

    if (header.snaplen == 0 || header.snaplen > kPcapMaxPacketSize) {
        return fail("Unsupported PCAP snap length.");
    }

    if (header.network != kPcapLinkTypeEthernet) {
        return fail("Unsupported PCAP link type. Ethernet is required.");
    }

    if (error != nullptr) {
        error->clear();
    }
    return true;
}

std::string ipToString(std::uint32_t ip) {
    std::ostringstream out;
    out << ((ip >> 24U) & 0xffU) << '.'
        << ((ip >> 16U) & 0xffU) << '.'
        << ((ip >> 8U) & 0xffU) << '.'
        << (ip & 0xffU);
    return out.str();
}

bool parseIPv4Address(const std::string& value, std::uint32_t& out) {
    std::istringstream input(value);
    unsigned int a = 0;
    unsigned int b = 0;
    unsigned int c = 0;
    unsigned int d = 0;
    char dot1 = '\0';
    char dot2 = '\0';
    char dot3 = '\0';

    if (!(input >> a >> dot1 >> b >> dot2 >> c >> dot3 >> d)) {
        return false;
    }

    if (dot1 != '.' || dot2 != '.' || dot3 != '.') {
        return false;
    }

    if (a > 255U || b > 255U || c > 255U || d > 255U) {
        return false;
    }

    input >> std::ws;
    if (!input.eof()) {
        return false;
    }

    out = (a << 24U) | (b << 16U) | (c << 8U) | d;
    return true;
}

std::string appTypeToString(AppType app_type) {
    switch (app_type) {
    case AppType::HTTP:
        return "HTTP";
    case AppType::HTTPS:
        return "HTTPS";
    case AppType::DNS:
        return "DNS";
    case AppType::GOOGLE:
        return "Google";
    case AppType::YOUTUBE:
        return "YouTube";
    case AppType::FACEBOOK:
        return "Facebook";
    case AppType::GITHUB:
        return "GitHub";
    case AppType::TIKTOK:
        return "TikTok";
    case AppType::INSTAGRAM:
        return "Instagram";
    case AppType::TWITTER:
        return "Twitter/X";
    case AppType::NETFLIX:
        return "Netflix";
    case AppType::UNKNOWN:
    default:
        return "Unknown";
    }
}

AppType appTypeFromString(const std::string& value) {
    AppType app_type = AppType::UNKNOWN;
    if (tryAppTypeFromString(value, app_type)) {
        return app_type;
    }

    return AppType::UNKNOWN;
}

bool tryAppTypeFromString(const std::string& value, AppType& out) {
    const auto normalized = normalizedAppName(value);

    if (normalized == "unknown") {
        out = AppType::UNKNOWN;
        return true;
    }
    if (normalized == "http") {
        out = AppType::HTTP;
        return true;
    }
    if (normalized == "https") {
        out = AppType::HTTPS;
        return true;
    }
    if (normalized == "dns") {
        out = AppType::DNS;
        return true;
    }
    if (normalized == "google") {
        out = AppType::GOOGLE;
        return true;
    }
    if (normalized == "youtube" || normalized == "yt") {
        out = AppType::YOUTUBE;
        return true;
    }
    if (normalized == "facebook" || normalized == "fb") {
        out = AppType::FACEBOOK;
        return true;
    }
    if (normalized == "github") {
        out = AppType::GITHUB;
        return true;
    }
    if (normalized == "tiktok") {
        out = AppType::TIKTOK;
        return true;
    }
    if (normalized == "instagram") {
        out = AppType::INSTAGRAM;
        return true;
    }
    if (normalized == "twitter" || normalized == "x" || normalized == "twitterx") {
        out = AppType::TWITTER;
        return true;
    }
    if (normalized == "netflix") {
        out = AppType::NETFLIX;
        return true;
    }

    return false;
}

AppType domainToAppType(const std::string& domain) {
    const auto normalized = lowerCopy(domain);

    if (containsToken(normalized, "youtube") ||
        containsToken(normalized, "googlevideo") ||
        containsToken(normalized, "ytimg")) {
        return AppType::YOUTUBE;
    }

    if (containsToken(normalized, "facebook") ||
        containsToken(normalized, "fbcdn")) {
        return AppType::FACEBOOK;
    }

    if (containsToken(normalized, "github")) {
        return AppType::GITHUB;
    }

    if (containsToken(normalized, "tiktok") ||
        containsToken(normalized, "tiktokcdn")) {
        return AppType::TIKTOK;
    }

    if (containsToken(normalized, "instagram") ||
        containsToken(normalized, "cdninstagram")) {
        return AppType::INSTAGRAM;
    }

    if (containsToken(normalized, "twitter") ||
        containsToken(normalized, "twimg") ||
        domainEqualsOrEndsWith(normalized, "x.com")) {
        return AppType::TWITTER;
    }

    if (containsToken(normalized, "netflix") ||
        containsToken(normalized, "nflxvideo")) {
        return AppType::NETFLIX;
    }

    if (containsToken(normalized, "google") ||
        containsToken(normalized, "gstatic")) {
        return AppType::GOOGLE;
    }

    return AppType::UNKNOWN;
}

AppType sniToAppType(const std::string& domain) {
    return domainToAppType(domain);
}

AppType portsToAppType(std::uint16_t src_port, std::uint16_t dst_port) {
    if (src_port == 53 || dst_port == 53) {
        return AppType::DNS;
    }
    if (src_port == 80 || dst_port == 80) {
        return AppType::HTTP;
    }
    if (src_port == 443 || dst_port == 443) {
        return AppType::HTTPS;
    }

    return AppType::UNKNOWN;
}

namespace std {

std::size_t hash<FiveTuple>::operator()(const FiveTuple& tuple) const noexcept {
    std::size_t seed = 0;
    hashCombine(seed, std::hash<std::uint32_t>{}(tuple.src_ip));
    hashCombine(seed, std::hash<std::uint32_t>{}(tuple.dst_ip));
    hashCombine(seed, std::hash<std::uint16_t>{}(tuple.src_port));
    hashCombine(seed, std::hash<std::uint16_t>{}(tuple.dst_port));
    hashCombine(seed, std::hash<std::uint8_t>{}(tuple.protocol));
    return seed;
}

} // namespace std
