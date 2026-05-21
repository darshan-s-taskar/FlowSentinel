#include "load_balancer.h"

#include <algorithm>
#include <functional>

LoadBalancer::LoadBalancer(std::size_t fast_path_count)
    : LoadBalancer(0, fast_path_count) {}

LoadBalancer::LoadBalancer(std::size_t load_balancer_id, std::size_t fast_path_count)
    : load_balancer_id_(load_balancer_id),
      fast_path_count_(std::max<std::size_t>(1, fast_path_count)) {
    stats_.load_balancer_id = load_balancer_id_;
    stats_.per_fast_path.resize(fast_path_count_, 0);
}

std::size_t LoadBalancer::chooseWorker(const FiveTuple& tuple) const {
    return std::hash<FiveTuple>{}(tuple) % fast_path_count_;
}

bool LoadBalancer::dispatch(const RawPacket& packet, const std::vector<ThreadSafeQueue<RawPacket>*>& output_queues) {
    ++stats_.packets_seen;

    if (output_queues.empty()) {
        ++stats_.dispatch_failures;
        return false;
    }

    const ParsedPacket parsed = parser_.parse(packet);
    std::size_t worker_id = 0;

    if (parsed.valid) {
        worker_id = chooseWorker(parsed.tuple);
    } else {
        ++stats_.invalid_packets;
        worker_id = next_fallback_worker_ % output_queues.size();
        ++next_fallback_worker_;
    }

    if (worker_id >= output_queues.size() || output_queues[worker_id] == nullptr) {
        ++stats_.dispatch_failures;
        return false;
    }

    if (!output_queues[worker_id]->push(packet)) {
        ++stats_.dispatch_failures;
        return false;
    }

    recordDispatch(worker_id);
    return true;
}

void LoadBalancer::run(
    ThreadSafeQueue<RawPacket>& input_queue,
    const std::vector<ThreadSafeQueue<RawPacket>*>& output_queues) {
    RawPacket packet;
    while (input_queue.pop(packet)) {
        dispatch(packet, output_queues);
    }
}

void LoadBalancer::recordDispatch(std::size_t worker_id) {
    if (worker_id >= stats_.per_fast_path.size()) {
        ++stats_.dispatch_failures;
        return;
    }

    ++stats_.packets_dispatched;
    ++stats_.per_fast_path[worker_id];
}

const LoadBalancerStats& LoadBalancer::stats() const {
    return stats_;
}
