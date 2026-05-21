#include "fast_path.h"
#include "json_report.h"
#include "load_balancer.h"
#include "pcap_reader.h"
#include "pcap_writer.h"
#include "rule_manager.h"
#include "thread_safe_queue.h"
#include "types.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace {

struct EngineConfig {
    std::string input_path;
    std::string output_path;
    RuleManager rules;
    std::size_t load_balancer_count = 2;
    std::size_t fast_path_count = 2;
    std::string report_json_path;
};

struct ReaderStats {
    std::uint64_t packets_read = 0;
    std::uint64_t bytes_read = 0;
    std::uint64_t enqueue_failures = 0;
};

struct WriterStats {
    std::uint64_t packets_written = 0;
    std::uint64_t bytes_written = 0;
    std::uint64_t write_failures = 0;
};

struct EngineReport {
    PacketStats packets;
    ReaderStats reader;
    WriterStats writer;
    std::unordered_map<AppType, std::uint64_t> application_counts;
    std::map<std::string, AppType> detected_domains;
    std::vector<LoadBalancerStats> load_balancer_stats;
    std::vector<FastPathStats> fast_path_stats;
};

void printUsage() {
    std::cerr
        << "Usage: dpi_engine input.pcap output.pcap [options]\n"
        << "Options:\n"
        << "  --block-app NAME        Drop flows classified as NAME\n"
        << "  --block-ip IPV4         Drop flows from source IPv4 address\n"
        << "  --block-domain TEXT     Drop flows whose detected domain contains TEXT\n"
        << "  --lbs N                 Number of load balancer threads, default 2\n"
        << "  --fps N                 Number of fast path worker threads, default 2\n"
        << "  --report-json PATH      Write the final report as JSON\n";
}

bool parsePositiveCount(const std::string& value, std::size_t& out) {
    if (value.empty()) {
        return false;
    }

    std::size_t parsed = 0;
    for (const char ch : value) {
        if (ch < '0' || ch > '9') {
            return false;
        }

        parsed = parsed * 10U + static_cast<std::size_t>(ch - '0');
    }

    if (parsed == 0) {
        return false;
    }

    out = parsed;
    return true;
}

bool parseArgs(int argc, char* argv[], EngineConfig& config) {
    if (argc < 3) {
        return false;
    }

    config.input_path = argv[1];
    config.output_path = argv[2];

    for (int index = 3; index < argc; index += 2) {
        const std::string flag = argv[index];
        if (index + 1 >= argc) {
            std::cerr << "Missing value after " << flag << ".\n";
            return false;
        }

        const std::string value = argv[index + 1];
        if (flag == "--report-json") {
            if (value.empty()) {
                std::cerr << "Missing path for --report-json.\n";
                return false;
            }
            config.report_json_path = value;
            continue;
        }

        if (flag == "--lbs") {
            if (!parsePositiveCount(value, config.load_balancer_count)) {
                std::cerr << "Invalid load balancer count for --lbs: " << value << '\n';
                return false;
            }
            continue;
        }

        if (flag == "--fps") {
            if (!parsePositiveCount(value, config.fast_path_count)) {
                std::cerr << "Invalid fast path count for --fps: " << value << '\n';
                return false;
            }
            continue;
        }

        std::string error;
        if (!config.rules.addCommandLineRule(flag, value, &error)) {
            std::cerr << error << '\n';
            return false;
        }
    }

    return true;
}

std::vector<AppType> sortedApplications(const std::unordered_map<AppType, std::uint64_t>& counts) {
    std::vector<AppType> apps;
    apps.reserve(counts.size());

    for (const auto& entry : counts) {
        apps.push_back(entry.first);
    }

    std::sort(apps.begin(), apps.end(), [](AppType lhs, AppType rhs) {
        return appTypeToString(lhs) < appTypeToString(rhs);
    });

    return apps;
}

void printRules(const RuleManager& rules) {
    std::cout << "\nActive rules:\n";
    if (rules.empty()) {
        std::cout << "  none\n";
        return;
    }

    if (!rules.blockedSourceIps().empty()) {
        std::vector<std::uint32_t> ips(
            rules.blockedSourceIps().begin(),
            rules.blockedSourceIps().end());
        std::sort(ips.begin(), ips.end());

        std::cout << "  Blocked IPs: ";
        for (std::size_t index = 0; index < ips.size(); ++index) {
            if (index > 0) {
                std::cout << ", ";
            }
            std::cout << ipToString(ips[index]);
        }
        std::cout << '\n';
    }

    if (!rules.blockedApplications().empty()) {
        std::vector<AppType> apps(
            rules.blockedApplications().begin(),
            rules.blockedApplications().end());
        std::sort(apps.begin(), apps.end(), [](AppType lhs, AppType rhs) {
            return appTypeToString(lhs) < appTypeToString(rhs);
        });

        std::cout << "  Blocked apps: ";
        for (std::size_t index = 0; index < apps.size(); ++index) {
            if (index > 0) {
                std::cout << ", ";
            }
            std::cout << appTypeToString(apps[index]);
        }
        std::cout << '\n';
    }

    if (!rules.blockedDomains().empty()) {
        std::cout << "  Blocked domains: ";
        for (std::size_t index = 0; index < rules.blockedDomains().size(); ++index) {
            if (index > 0) {
                std::cout << ", ";
            }
            std::cout << rules.blockedDomains()[index];
        }
        std::cout << '\n';
    }
}

void printReport(const EngineConfig& config, const EngineReport& report) {
    std::cout << "DPI ENGINE REPORT\n";
    std::cout << "=================\n";
    std::cout << "Input file: " << config.input_path << '\n';
    std::cout << "Output file: " << config.output_path << "\n\n";

    std::cout << "Total packets:      " << report.packets.total_packets << '\n';
    std::cout << "Total bytes:        " << report.packets.total_bytes << '\n';
    std::cout << "TCP packets:        " << report.packets.tcp_packets << '\n';
    std::cout << "UDP packets:        " << report.packets.udp_packets << '\n';
    std::cout << "Forwarded packets:  " << report.packets.forwarded_packets << '\n';
    std::cout << "Dropped packets:    " << report.packets.dropped_packets << '\n';

    printRules(config.rules);

    std::cout << "\nApplication breakdown:\n";
    if (report.application_counts.empty()) {
        std::cout << "  none\n";
    } else {
        for (const AppType app_type : sortedApplications(report.application_counts)) {
            const auto count = report.application_counts.at(app_type);
            const bool blocked =
                config.rules.blockedApplications().find(app_type) != config.rules.blockedApplications().end();
            std::cout << "  " << std::left << std::setw(12) << appTypeToString(app_type)
                << std::right << count;
            if (blocked) {
                std::cout << " BLOCKED";
            }
            std::cout << '\n';
        }
    }

    std::cout << "\nDetected domains:\n";
    if (report.detected_domains.empty()) {
        std::cout << "  none\n";
    } else {
        for (const auto& entry : report.detected_domains) {
            std::cout << "  " << entry.first << " -> " << appTypeToString(entry.second) << '\n';
        }
    }

    std::cout << "\nThread stats:\n";
    std::cout << "  Reader: packets=" << report.reader.packets_read
        << " bytes=" << report.reader.bytes_read
        << " enqueue_failures=" << report.reader.enqueue_failures << '\n';
    std::cout << "  Writer: packets=" << report.writer.packets_written
        << " bytes=" << report.writer.bytes_written
        << " write_failures=" << report.writer.write_failures << '\n';

    for (const auto& stats : report.load_balancer_stats) {
        std::cout << "  LB " << stats.load_balancer_id
            << ": seen=" << stats.packets_seen
            << " dispatched=" << stats.packets_dispatched
            << " invalid=" << stats.invalid_packets
            << " failures=" << stats.dispatch_failures << '\n';
    }

    for (const auto& stats : report.fast_path_stats) {
        std::cout << "  FP " << stats.worker_id
            << ": seen=" << stats.packets_seen
            << " parsed=" << stats.packets_parsed
            << " tcp=" << stats.tcp_packets
            << " udp=" << stats.udp_packets
            << " forwarded=" << stats.packets_forwarded
            << " dropped=" << stats.packets_dropped
            << " invalid=" << stats.invalid_packets
            << " output_failures=" << stats.output_push_failures << '\n';
    }
}

void aggregateFastPathStats(const std::vector<std::unique_ptr<FastPathWorker>>& fast_paths, EngineReport& report) {
    for (const auto& fast_path : fast_paths) {
        const FastPathStats& stats = fast_path->stats();
        report.fast_path_stats.push_back(stats);

        report.packets.total_packets += stats.packets_seen;
        report.packets.total_bytes += stats.bytes_seen;
        report.packets.tcp_packets += stats.tcp_packets;
        report.packets.udp_packets += stats.udp_packets;
        report.packets.forwarded_packets += stats.packets_forwarded;
        report.packets.dropped_packets += stats.packets_dropped;

        for (const auto& entry : stats.application_counts) {
            report.application_counts[entry.first] += entry.second;
        }

        for (const auto& entry : stats.detected_domains) {
            report.detected_domains[entry.first] = entry.second;
        }
    }
}

bool writeJsonReport(const std::string& path, const EngineConfig& config, const EngineReport& report) {
    std::ofstream output(path);
    if (!output) {
        std::cerr << "Could not create JSON report: " << path << '\n';
        return false;
    }

    output << "{\n";
    json_report::indent(output, 2);
    output << "\"app\": \"FlowSentinel\",\n";
    json_report::indent(output, 2);
    output << "\"engine\": \"dpi_engine\",\n";
    json_report::indent(output, 2);
    output << "\"input_file\": ";
    json_report::writeString(output, config.input_path);
    output << ",\n";
    json_report::indent(output, 2);
    output << "\"output_file\": ";
    json_report::writeString(output, config.output_path);
    output << ",\n";
    json_report::indent(output, 2);
    output << "\"total_packets\": " << report.packets.total_packets << ",\n";
    json_report::indent(output, 2);
    output << "\"total_bytes\": " << report.packets.total_bytes << ",\n";
    json_report::indent(output, 2);
    output << "\"tcp_packets\": " << report.packets.tcp_packets << ",\n";
    json_report::indent(output, 2);
    output << "\"udp_packets\": " << report.packets.udp_packets << ",\n";
    json_report::indent(output, 2);
    output << "\"forwarded_packets\": " << report.packets.forwarded_packets << ",\n";
    json_report::indent(output, 2);
    output << "\"dropped_packets\": " << report.packets.dropped_packets << ",\n";
    json_report::writeActiveRules(output, config.rules, 2);
    output << ",\n";
    json_report::writeApplicationBreakdown(output, report.application_counts, 2);
    output << ",\n";
    json_report::writeDetectedDomains(output, report.detected_domains, 2);
    output << ",\n";

    json_report::indent(output, 2);
    output << "\"thread_stats\": {\n";
    json_report::indent(output, 4);
    output << "\"reader\": { \"packets\": " << report.reader.packets_read
        << ", \"bytes\": " << report.reader.bytes_read
        << ", \"enqueue_failures\": " << report.reader.enqueue_failures << " },\n";
    json_report::indent(output, 4);
    output << "\"writer\": { \"packets\": " << report.writer.packets_written
        << ", \"bytes\": " << report.writer.bytes_written
        << ", \"write_failures\": " << report.writer.write_failures << " },\n";

    json_report::indent(output, 4);
    output << "\"load_balancers\": [\n";
    for (std::size_t index = 0; index < report.load_balancer_stats.size(); ++index) {
        const auto& stats = report.load_balancer_stats[index];
        json_report::indent(output, 6);
        output << "{ \"id\": " << stats.load_balancer_id
            << ", \"packets_seen\": " << stats.packets_seen
            << ", \"packets_dispatched\": " << stats.packets_dispatched
            << ", \"invalid_packets\": " << stats.invalid_packets
            << ", \"dispatch_failures\": " << stats.dispatch_failures
            << ", \"per_fast_path\": [";
        for (std::size_t fp_index = 0; fp_index < stats.per_fast_path.size(); ++fp_index) {
            if (fp_index > 0) {
                output << ", ";
            }
            output << stats.per_fast_path[fp_index];
        }
        output << "] }";
        if (index + 1 < report.load_balancer_stats.size()) {
            output << ',';
        }
        output << '\n';
    }
    json_report::indent(output, 4);
    output << "],\n";

    json_report::indent(output, 4);
    output << "\"fast_paths\": [\n";
    for (std::size_t index = 0; index < report.fast_path_stats.size(); ++index) {
        const auto& stats = report.fast_path_stats[index];
        json_report::indent(output, 6);
        output << "{ \"id\": " << stats.worker_id
            << ", \"packets_seen\": " << stats.packets_seen
            << ", \"packets_parsed\": " << stats.packets_parsed
            << ", \"tcp_packets\": " << stats.tcp_packets
            << ", \"udp_packets\": " << stats.udp_packets
            << ", \"forwarded_packets\": " << stats.packets_forwarded
            << ", \"dropped_packets\": " << stats.packets_dropped
            << ", \"invalid_packets\": " << stats.invalid_packets
            << ", \"bytes_seen\": " << stats.bytes_seen
            << ", \"output_push_failures\": " << stats.output_push_failures
            << " }";
        if (index + 1 < report.fast_path_stats.size()) {
            output << ',';
        }
        output << '\n';
    }
    json_report::indent(output, 4);
    output << "]\n";
    json_report::indent(output, 2);
    output << "}\n";
    output << "}\n";

    if (!output) {
        std::cerr << "Could not finish writing JSON report: " << path << '\n';
        return false;
    }

    return true;
}

} // namespace

int main(int argc, char* argv[]) {
    EngineConfig config;
    if (!parseArgs(argc, argv, config)) {
        printUsage();
        return 1;
    }

    PcapReader reader;
    if (!reader.open(config.input_path)) {
        std::cerr << reader.error() << '\n';
        return 1;
    }

    PcapWriter writer;
    if (!writer.open(config.output_path, reader.globalHeader())) {
        std::cerr << writer.error() << '\n';
        return 1;
    }

    std::vector<std::unique_ptr<ThreadSafeQueue<RawPacket>>> lb_queues;
    lb_queues.reserve(config.load_balancer_count);
    for (std::size_t index = 0; index < config.load_balancer_count; ++index) {
        lb_queues.push_back(std::make_unique<ThreadSafeQueue<RawPacket>>());
    }

    std::vector<std::unique_ptr<ThreadSafeQueue<RawPacket>>> fast_path_queues;
    fast_path_queues.reserve(config.fast_path_count);
    for (std::size_t index = 0; index < config.fast_path_count; ++index) {
        fast_path_queues.push_back(std::make_unique<ThreadSafeQueue<RawPacket>>());
    }

    std::vector<ThreadSafeQueue<RawPacket>*> fast_path_queue_ptrs;
    fast_path_queue_ptrs.reserve(fast_path_queues.size());
    for (auto& queue : fast_path_queues) {
        fast_path_queue_ptrs.push_back(queue.get());
    }

    ThreadSafeQueue<RawPacket> output_queue;

    std::vector<std::unique_ptr<LoadBalancer>> load_balancers;
    load_balancers.reserve(config.load_balancer_count);
    for (std::size_t index = 0; index < config.load_balancer_count; ++index) {
        load_balancers.push_back(std::make_unique<LoadBalancer>(index, config.fast_path_count));
    }

    std::vector<std::unique_ptr<FastPathWorker>> fast_paths;
    fast_paths.reserve(config.fast_path_count);
    for (std::size_t index = 0; index < config.fast_path_count; ++index) {
        fast_paths.push_back(std::make_unique<FastPathWorker>(index, config.rules));
    }

    EngineReport report;
    std::atomic<bool> failed{false};
    std::mutex error_mutex;
    std::string error_message;

    auto setError = [&](std::string message) {
        bool expected = false;
        if (failed.compare_exchange_strong(expected, true)) {
            std::lock_guard<std::mutex> lock(error_mutex);
            error_message = std::move(message);
        }
    };

    std::thread writer_thread([&] {
        RawPacket packet;
        while (output_queue.pop(packet)) {
            if (!writer.writePacket(packet)) {
                ++report.writer.write_failures;
                setError(writer.error());
                output_queue.close();
                break;
            }

            ++report.writer.packets_written;
            report.writer.bytes_written += packet.data.size();
        }
    });

    std::vector<std::thread> fast_path_threads;
    fast_path_threads.reserve(fast_paths.size());
    for (std::size_t index = 0; index < fast_paths.size(); ++index) {
        fast_path_threads.emplace_back([&, index] {
            fast_paths[index]->run(*fast_path_queues[index], output_queue);
        });
    }

    std::vector<std::thread> load_balancer_threads;
    load_balancer_threads.reserve(load_balancers.size());
    for (std::size_t index = 0; index < load_balancers.size(); ++index) {
        load_balancer_threads.emplace_back([&, index] {
            load_balancers[index]->run(*lb_queues[index], fast_path_queue_ptrs);
        });
    }

    std::thread reader_thread([&] {
        RawPacket packet;
        std::size_t next_load_balancer = 0;

        while (!failed.load() && reader.readPacket(packet)) {
            ++report.reader.packets_read;
            report.reader.bytes_read += packet.data.size();

            ThreadSafeQueue<RawPacket>& queue = *lb_queues[next_load_balancer % lb_queues.size()];
            ++next_load_balancer;

            if (!queue.push(packet)) {
                ++report.reader.enqueue_failures;
                setError("Reader could not enqueue packet for load balancer.");
                break;
            }
        }

        if (!reader.error().empty()) {
            setError(reader.error());
        }

        for (auto& queue : lb_queues) {
            queue->close();
        }
    });

    reader_thread.join();

    for (auto& thread : load_balancer_threads) {
        thread.join();
    }

    for (auto& queue : fast_path_queues) {
        queue->close();
    }

    for (auto& thread : fast_path_threads) {
        thread.join();
    }

    output_queue.close();
    writer_thread.join();

    for (const auto& load_balancer : load_balancers) {
        report.load_balancer_stats.push_back(load_balancer->stats());
    }
    aggregateFastPathStats(fast_paths, report);

    if (failed.load()) {
        std::lock_guard<std::mutex> lock(error_mutex);
        std::cerr << error_message << '\n';
        return 1;
    }

    printReport(config, report);
    if (!config.report_json_path.empty() && !writeJsonReport(config.report_json_path, config, report)) {
        return 1;
    }
    return 0;
}
