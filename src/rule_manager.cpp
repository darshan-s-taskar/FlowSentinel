#include "rule_manager.h"

#include <algorithm>
#include <cctype>
#include <utility>

namespace {

std::string lowerCopy(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return value;
}

std::string trimCopy(std::string value) {
    const auto first = std::find_if(value.begin(), value.end(), [](unsigned char ch) {
        return !std::isspace(ch);
    });

    if (first == value.end()) {
        return {};
    }

    const auto last = std::find_if(value.rbegin(), value.rend(), [](unsigned char ch) {
        return !std::isspace(ch);
    }).base();

    return std::string(first, last);
}

bool containsCaseInsensitive(const std::string& haystack, const std::string& needle) {
    if (needle.empty()) {
        return false;
    }

    return lowerCopy(haystack).find(needle) != std::string::npos;
}

void setError(std::string* error, const std::string& message) {
    if (error != nullptr) {
        *error = message;
    }
}

} // namespace

void RuleManager::blockSourceIp(std::uint32_t ip) {
    blocked_source_ips_.insert(ip);
}

bool RuleManager::blockSourceIp(const std::string& ip, std::string* error) {
    std::uint32_t parsed_ip = 0;
    if (!parseIPv4Address(ip, parsed_ip)) {
        setError(error, "Invalid IPv4 address for --block-ip: " + ip);
        return false;
    }

    blockSourceIp(parsed_ip);
    setError(error, {});
    return true;
}

void RuleManager::blockApplication(AppType app_type) {
    blocked_applications_.insert(app_type);
}

bool RuleManager::blockApplicationByName(const std::string& app_name, std::string* error) {
    AppType app_type = AppType::UNKNOWN;
    if (!tryAppTypeFromString(app_name, app_type)) {
        setError(error, "Unknown application for --block-app: " + app_name);
        return false;
    }

    blockApplication(app_type);
    setError(error, {});
    return true;
}

void RuleManager::blockDomain(std::string domain_substring) {
    auto normalized = lowerCopy(trimCopy(std::move(domain_substring)));
    if (!normalized.empty()) {
        blocked_domains_.push_back(std::move(normalized));
    }
}

bool RuleManager::addCommandLineRule(const std::string& flag, const std::string& value, std::string* error) {
    if (flag == "--block-ip") {
        return blockSourceIp(value, error);
    }

    if (flag == "--block-app") {
        return blockApplicationByName(value, error);
    }

    if (flag == "--block-domain") {
        const auto normalized = trimCopy(value);
        if (normalized.empty()) {
            setError(error, "Missing domain substring for --block-domain.");
            return false;
        }

        blockDomain(normalized);
        setError(error, {});
        return true;
    }

    setError(error, "Unknown option: " + flag);
    return false;
}

bool RuleManager::shouldBlock(const Flow& flow) const {
    if (flow.blocked) {
        return true;
    }

    if (blocked_source_ips_.find(flow.tuple.src_ip) != blocked_source_ips_.end()) {
        return true;
    }

    if (blocked_applications_.find(flow.app_type) != blocked_applications_.end()) {
        return true;
    }

    for (const auto& blocked_domain : blocked_domains_) {
        if (containsCaseInsensitive(flow.domain, blocked_domain)) {
            return true;
        }
    }

    return false;
}

bool RuleManager::empty() const {
    return blocked_source_ips_.empty() &&
        blocked_applications_.empty() &&
        blocked_domains_.empty();
}

const std::unordered_set<std::uint32_t>& RuleManager::blockedSourceIps() const {
    return blocked_source_ips_;
}

const std::unordered_set<AppType>& RuleManager::blockedApplications() const {
    return blocked_applications_;
}

const std::vector<std::string>& RuleManager::blockedDomains() const {
    return blocked_domains_;
}
