#pragma once

#include "fast_path.h"
#include "load_balancer.h"
#include "rule_manager.h"
#include "types.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

struct DpiEngineConfig {
    std::string input_path;
    std::string output_path;
    RuleManager rules;
    std::size_t load_balancer_count = 2;
    std::size_t fast_path_count = 2;
    bool multithreaded = false;
};

struct DpiReport {
    std::uint64_t total_packets = 0;
    std::uint64_t total_bytes = 0;
    std::uint64_t tcp_packets = 0;
    std::uint64_t udp_packets = 0;
    std::uint64_t forwarded_packets = 0;
    std::uint64_t dropped_packets = 0;
    std::unordered_map<AppType, std::uint64_t> application_counts;
    std::unordered_map<std::string, AppType> detected_domains;
    std::vector<LoadBalancerStats> load_balancer_stats;
    std::vector<FastPathStats> fast_path_stats;
};

class DpiEngine {
public:
    explicit DpiEngine(DpiEngineConfig config);

    int run();
    const DpiReport& report() const;

private:
    DpiEngineConfig config_;
    DpiReport report_;
};
