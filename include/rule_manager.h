#pragma once

#include "types.h"

#include <cstdint>
#include <string>
#include <unordered_set>
#include <vector>

class RuleManager {
public:
    void blockSourceIp(std::uint32_t ip);
    bool blockSourceIp(const std::string& ip, std::string* error = nullptr);
    void blockApplication(AppType app_type);
    bool blockApplicationByName(const std::string& app_name, std::string* error = nullptr);
    void blockDomain(std::string domain_substring);
    bool addCommandLineRule(const std::string& flag, const std::string& value, std::string* error = nullptr);

    bool shouldBlock(const Flow& flow) const;
    bool empty() const;

    const std::unordered_set<std::uint32_t>& blockedSourceIps() const;
    const std::unordered_set<AppType>& blockedApplications() const;
    const std::vector<std::string>& blockedDomains() const;

private:
    std::unordered_set<std::uint32_t> blocked_source_ips_;
    std::unordered_set<AppType> blocked_applications_;
    std::vector<std::string> blocked_domains_;
};
