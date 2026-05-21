#include "json_report.h"
#include "packet_parser.h"
#include "pcap_reader.h"
#include "pcap_writer.h"
#include "rule_manager.h"
#include "sni_extractor.h"
#include "types.h"

#include <algorithm>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

struct EngineReport {
    std::string input_path;
    std::string output_path;
    PacketStats packets;
    std::unordered_map<AppType, std::uint64_t> application_counts;
    std::map<std::string, AppType> detected_domains;
};

struct CliOptions {
    RuleManager rules;
    std::string report_json_path;
};

void printUsage() {
    std::cerr
        << "Usage: dpi_simple input.pcap output.pcap [options]\n"
        << "Options:\n"
        << "  --block-app NAME        Drop flows classified as NAME\n"
        << "  --block-ip IPV4         Drop flows from source IPv4 address\n"
        << "  --block-domain TEXT     Drop flows whose detected domain contains TEXT\n"
        << "  --report-json PATH      Write the final report as JSON\n";
}

bool parseOptions(int argc, char* argv[], CliOptions& options) {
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
            options.report_json_path = value;
            continue;
        }

        std::string error;
        if (!options.rules.addCommandLineRule(flag, value, &error)) {
            std::cerr << error << '\n';
            return false;
        }
    }

    return true;
}

bool isPortLevelApp(AppType app_type) {
    return app_type == AppType::DNS ||
        app_type == AppType::HTTP ||
        app_type == AppType::HTTPS;
}

AppType classifyPacket(
    const ParsedPacket& parsed,
    const PacketParser& parser,
    const SNIExtractor& sni_extractor,
    const HTTPHostExtractor& http_host_extractor,
    Flow& flow,
    EngineReport& report) {
    AppType app_type = parser.classifyByPort(parsed);

    std::optional<std::string> detected_domain;
    if (parsed.has_tcp) {
        detected_domain = sni_extractor.extract(parsed.payload, parsed.payload_length);
        if (!detected_domain) {
            detected_domain = http_host_extractor.extract(parsed.payload, parsed.payload_length);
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
        report.detected_domains[*detected_domain] = reported_domain_type;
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

void printReport(const EngineReport& report, const RuleManager& rules) {
    std::cout << "DPI ENGINE REPORT\n";
    std::cout << "=================\n";
    std::cout << "Input file: " << report.input_path << '\n';
    std::cout << "Output file: " << report.output_path << "\n\n";

    std::cout << "Total packets:      " << report.packets.total_packets << '\n';
    std::cout << "Total bytes:        " << report.packets.total_bytes << '\n';
    std::cout << "TCP packets:        " << report.packets.tcp_packets << '\n';
    std::cout << "UDP packets:        " << report.packets.udp_packets << '\n';
    std::cout << "Forwarded packets:  " << report.packets.forwarded_packets << '\n';
    std::cout << "Dropped packets:    " << report.packets.dropped_packets << '\n';

    printRules(rules);

    std::cout << "\nApplication breakdown:\n";
    if (report.application_counts.empty()) {
        std::cout << "  none\n";
    } else {
        for (const AppType app_type : sortedApplications(report.application_counts)) {
            const auto count = report.application_counts.at(app_type);
            const bool blocked = rules.blockedApplications().find(app_type) != rules.blockedApplications().end();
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
}

bool writeJsonReport(const std::string& path, const EngineReport& report, const RuleManager& rules) {
    std::ofstream output(path);
    if (!output) {
        std::cerr << "Could not create JSON report: " << path << '\n';
        return false;
    }

    output << "{\n";
    json_report::indent(output, 2);
    output << "\"app\": \"FlowSentinel\",\n";
    json_report::indent(output, 2);
    output << "\"engine\": \"dpi_simple\",\n";
    json_report::indent(output, 2);
    output << "\"input_file\": ";
    json_report::writeString(output, report.input_path);
    output << ",\n";
    json_report::indent(output, 2);
    output << "\"output_file\": ";
    json_report::writeString(output, report.output_path);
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
    json_report::writeActiveRules(output, rules, 2);
    output << ",\n";
    json_report::writeApplicationBreakdown(output, report.application_counts, 2);
    output << ",\n";
    json_report::writeDetectedDomains(output, report.detected_domains, 2);
    output << "\n}\n";

    if (!output) {
        std::cerr << "Could not finish writing JSON report: " << path << '\n';
        return false;
    }

    return true;
}

} // namespace

int main(int argc, char* argv[]) {
    if (argc < 3) {
        printUsage();
        return 1;
    }

    CliOptions options;
    if (!parseOptions(argc, argv, options)) {
        printUsage();
        return 1;
    }

    EngineReport report;
    report.input_path = argv[1];
    report.output_path = argv[2];

    PcapReader reader;
    if (!reader.open(report.input_path)) {
        std::cerr << reader.error() << '\n';
        return 1;
    }

    PcapWriter writer;
    if (!writer.open(report.output_path, reader.globalHeader())) {
        std::cerr << writer.error() << '\n';
        return 1;
    }

    PacketParser parser;
    SNIExtractor sni_extractor;
    HTTPHostExtractor http_host_extractor;
    std::unordered_map<FiveTuple, Flow> flows;

    RawPacket packet;
    while (reader.readPacket(packet)) {
        ++report.packets.total_packets;
        report.packets.total_bytes += packet.data.size();

        const ParsedPacket parsed = parser.parse(packet);

        bool should_drop = false;
        AppType app_type = AppType::UNKNOWN;

        if (parsed.valid) {
            if (parsed.has_tcp) {
                ++report.packets.tcp_packets;
            }
            if (parsed.has_udp) {
                ++report.packets.udp_packets;
            }

            Flow& flow = flows[parsed.tuple];
            if (flow.packets == 0) {
                flow.tuple = parsed.tuple;
            }

            ++flow.packets;
            flow.bytes += packet.data.size();

            app_type = classifyPacket(
                parsed,
                parser,
                sni_extractor,
                http_host_extractor,
                flow,
                report);

            if (options.rules.shouldBlock(flow)) {
                flow.blocked = true;
                should_drop = true;
            }
        } else {
            should_drop = options.rules.blockedApplications().find(AppType::UNKNOWN) !=
                options.rules.blockedApplications().end();
        }

        ++report.application_counts[app_type];

        if (should_drop) {
            ++report.packets.dropped_packets;
            continue;
        }

        if (!writer.writePacket(packet)) {
            std::cerr << writer.error() << '\n';
            return 1;
        }
        ++report.packets.forwarded_packets;
    }

    if (!reader.error().empty()) {
        std::cerr << reader.error() << '\n';
        return 1;
    }

    printReport(report, options.rules);
    if (!options.report_json_path.empty() && !writeJsonReport(options.report_json_path, report, options.rules)) {
        return 1;
    }
    return 0;
}
