#pragma once

#include "packet_parser.h"
#include "rule_manager.h"
#include "sni_extractor.h"
#include "thread_safe_queue.h"
#include "types.h"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <unordered_map>

struct FastPathStats {
    std::size_t worker_id = 0;
    std::uint64_t packets_seen = 0;
    std::uint64_t packets_parsed = 0;
    std::uint64_t packets_forwarded = 0;
    std::uint64_t packets_dropped = 0;
    std::uint64_t invalid_packets = 0;
    std::uint64_t tcp_packets = 0;
    std::uint64_t udp_packets = 0;
    std::uint64_t bytes_seen = 0;
    std::uint64_t output_push_failures = 0;
    std::unordered_map<AppType, std::uint64_t> application_counts;
    std::map<std::string, AppType> detected_domains;
};

class FastPathWorker {
public:
    FastPathWorker(std::size_t worker_id, RuleManager rules);

    void process(const RawPacket& packet);
    bool process(const RawPacket& packet, RawPacket& forwarded_packet);
    void run(ThreadSafeQueue<RawPacket>& input_queue, ThreadSafeQueue<RawPacket>& output_queue);

    std::size_t flowCount() const;
    const FastPathStats& stats() const;

private:
    AppType classifyPacket(const ParsedPacket& parsed, Flow& flow);

    std::size_t worker_id_ = 0;
    RuleManager rules_;
    PacketParser parser_;
    SNIExtractor sni_extractor_;
    HTTPHostExtractor http_host_extractor_;
    std::unordered_map<FiveTuple, Flow> flows_;
    FastPathStats stats_;
};
