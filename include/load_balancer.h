#pragma once

#include "packet_parser.h"
#include "thread_safe_queue.h"
#include "types.h"

#include <cstddef>
#include <cstdint>
#include <vector>

struct LoadBalancerStats {
    std::size_t load_balancer_id = 0;
    std::uint64_t packets_seen = 0;
    std::uint64_t packets_dispatched = 0;
    std::uint64_t invalid_packets = 0;
    std::uint64_t dispatch_failures = 0;
    std::vector<std::uint64_t> per_fast_path;
};

class LoadBalancer {
public:
    explicit LoadBalancer(std::size_t fast_path_count);
    LoadBalancer(std::size_t load_balancer_id, std::size_t fast_path_count);

    std::size_t chooseWorker(const FiveTuple& tuple) const;
    bool dispatch(const RawPacket& packet, const std::vector<ThreadSafeQueue<RawPacket>*>& output_queues);
    void run(ThreadSafeQueue<RawPacket>& input_queue, const std::vector<ThreadSafeQueue<RawPacket>*>& output_queues);
    void recordDispatch(std::size_t worker_id);

    const LoadBalancerStats& stats() const;

private:
    std::size_t load_balancer_id_ = 0;
    std::size_t fast_path_count_ = 1;
    std::size_t next_fallback_worker_ = 0;
    PacketParser parser_;
    LoadBalancerStats stats_;
};
