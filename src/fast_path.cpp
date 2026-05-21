#include "fast_path.h"

#include <utility>

namespace {

bool isPortLevelApp(AppType app_type) {
    return app_type == AppType::DNS ||
        app_type == AppType::HTTP ||
        app_type == AppType::HTTPS;
}

} // namespace

FastPathWorker::FastPathWorker(std::size_t worker_id, RuleManager rules)
    : worker_id_(worker_id),
      rules_(std::move(rules)) {
    stats_.worker_id = worker_id_;
}

void FastPathWorker::process(const RawPacket& packet) {
    RawPacket ignored;
    process(packet, ignored);
}

bool FastPathWorker::process(const RawPacket& packet, RawPacket& forwarded_packet) {
    ++stats_.packets_seen;
    stats_.bytes_seen += packet.data.size();

    const ParsedPacket parsed = parser_.parse(packet);
    bool should_drop = false;
    AppType app_type = AppType::UNKNOWN;

    if (parsed.valid) {
        ++stats_.packets_parsed;

        if (parsed.has_tcp) {
            ++stats_.tcp_packets;
        }
        if (parsed.has_udp) {
            ++stats_.udp_packets;
        }

        Flow& flow = flows_[parsed.tuple];
        if (flow.packets == 0) {
            flow.tuple = parsed.tuple;
        }

        ++flow.packets;
        flow.bytes += packet.data.size();

        app_type = classifyPacket(parsed, flow);

        if (rules_.shouldBlock(flow)) {
            flow.blocked = true;
            should_drop = true;
        }
    } else {
        ++stats_.invalid_packets;
        should_drop = rules_.blockedApplications().find(AppType::UNKNOWN) != rules_.blockedApplications().end();
    }

    ++stats_.application_counts[app_type];

    if (should_drop) {
        ++stats_.packets_dropped;
        return false;
    }

    forwarded_packet = packet;
    ++stats_.packets_forwarded;
    return true;
}

void FastPathWorker::run(ThreadSafeQueue<RawPacket>& input_queue, ThreadSafeQueue<RawPacket>& output_queue) {
    RawPacket packet;
    while (input_queue.pop(packet)) {
        RawPacket forwarded_packet;
        if (!process(packet, forwarded_packet)) {
            continue;
        }

        if (!output_queue.push(std::move(forwarded_packet))) {
            ++stats_.output_push_failures;
            break;
        }
    }
}

std::size_t FastPathWorker::flowCount() const {
    return flows_.size();
}

AppType FastPathWorker::classifyPacket(const ParsedPacket& parsed, Flow& flow) {
    AppType app_type = parser_.classifyByPort(parsed);

    std::optional<std::string> detected_domain;
    if (parsed.has_tcp) {
        detected_domain = sni_extractor_.extract(parsed.payload, parsed.payload_length);
        if (!detected_domain) {
            detected_domain = http_host_extractor_.extract(parsed.payload, parsed.payload_length);
        }
    }

    if (detected_domain && !detected_domain->empty()) {
        flow.domain = *detected_domain;

        const AppType domain_app_type = domainToAppType(*detected_domain);
        if (domain_app_type != AppType::UNKNOWN) {
            app_type = domain_app_type;
        }

        const AppType reported_domain_type =
            domain_app_type == AppType::UNKNOWN ? app_type : domain_app_type;
        stats_.detected_domains[*detected_domain] = reported_domain_type;
    }

    if (flow.app_type != AppType::UNKNOWN && app_type == AppType::UNKNOWN) {
        app_type = flow.app_type;
    } else if (flow.app_type != AppType::UNKNOWN &&
        !isPortLevelApp(flow.app_type) &&
        isPortLevelApp(app_type)) {
        app_type = flow.app_type;
    }

    flow.app_type = app_type;
    return app_type;
}

const FastPathStats& FastPathWorker::stats() const {
    return stats_;
}
