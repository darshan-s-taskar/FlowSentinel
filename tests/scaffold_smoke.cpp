#include "dpi_engine.h"
#include "fast_path.h"
#include "load_balancer.h"
#include "packet_parser.h"
#include "rule_manager.h"
#include "sni_extractor.h"
#include "thread_safe_queue.h"
#include "types.h"

#include <functional>
#include <string>
#include <vector>

namespace {

void appendU16(std::vector<std::uint8_t>& bytes, std::uint16_t value) {
    bytes.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xffU));
    bytes.push_back(static_cast<std::uint8_t>(value & 0xffU));
}

void appendU24(std::vector<std::uint8_t>& bytes, std::uint32_t value) {
    bytes.push_back(static_cast<std::uint8_t>((value >> 16U) & 0xffU));
    bytes.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xffU));
    bytes.push_back(static_cast<std::uint8_t>(value & 0xffU));
}

std::vector<std::uint8_t> makeClientHelloWithSni(const std::string& domain) {
    std::vector<std::uint8_t> sni_extension;
    appendU16(sni_extension, 0x0000);

    std::vector<std::uint8_t> sni_data;
    appendU16(sni_data, static_cast<std::uint16_t>(1U + 2U + domain.size()));
    sni_data.push_back(0x00);
    appendU16(sni_data, static_cast<std::uint16_t>(domain.size()));
    sni_data.insert(sni_data.end(), domain.begin(), domain.end());

    appendU16(sni_extension, static_cast<std::uint16_t>(sni_data.size()));
    sni_extension.insert(sni_extension.end(), sni_data.begin(), sni_data.end());

    std::vector<std::uint8_t> hello_body;
    appendU16(hello_body, 0x0303);
    hello_body.insert(hello_body.end(), 32, 0x00);
    hello_body.push_back(0x00);
    appendU16(hello_body, 2);
    appendU16(hello_body, 0x1301);
    hello_body.push_back(1);
    hello_body.push_back(0);
    appendU16(hello_body, static_cast<std::uint16_t>(sni_extension.size()));
    hello_body.insert(hello_body.end(), sni_extension.begin(), sni_extension.end());

    std::vector<std::uint8_t> handshake;
    handshake.push_back(0x01);
    appendU24(handshake, static_cast<std::uint32_t>(hello_body.size()));
    handshake.insert(handshake.end(), hello_body.begin(), hello_body.end());

    std::vector<std::uint8_t> record;
    record.push_back(0x16);
    record.push_back(0x03);
    record.push_back(0x03);
    appendU16(record, static_cast<std::uint16_t>(handshake.size()));
    record.insert(record.end(), handshake.begin(), handshake.end());
    return record;
}

} // namespace

int main() {
    FiveTuple tuple;
    tuple.src_ip = 0x0a000001U;
    tuple.dst_ip = 0x0a000002U;
    tuple.src_port = 12345;
    tuple.dst_port = 443;
    tuple.protocol = 6;

    if (appTypeToString(AppType::YOUTUBE) != "YouTube") {
        return 1;
    }

    AppType parsed_app = AppType::UNKNOWN;
    if (!tryAppTypeFromString("Twitter/X", parsed_app) || parsed_app != AppType::TWITTER) {
        return 1;
    }

    if (!tryAppTypeFromString("x", parsed_app) || parsed_app != AppType::TWITTER) {
        return 1;
    }

    if (tryAppTypeFromString("definitely-not-an-app", parsed_app)) {
        return 1;
    }

    if (domainToAppType("r3---sn.googlevideo.com") != AppType::YOUTUBE) {
        return 1;
    }

    if (domainToAppType("STATIC.FBCDN.NET") != AppType::FACEBOOK) {
        return 1;
    }

    if (domainToAppType("api.github.com") != AppType::GITHUB) {
        return 1;
    }

    if (domainToAppType("www.x.com") != AppType::TWITTER) {
        return 1;
    }

    if (domainToAppType("www.notx.com") != AppType::UNKNOWN) {
        return 1;
    }

    if (portsToAppType(12345, 53) != AppType::DNS ||
        portsToAppType(80, 12345) != AppType::HTTP ||
        portsToAppType(12345, 443) != AppType::HTTPS ||
        portsToAppType(12345, 444) != AppType::UNKNOWN) {
        return 1;
    }

    std::uint32_t parsed_ip = 0;
    if (!parseIPv4Address("10.0.0.1", parsed_ip)) {
        return 1;
    }

    LoadBalancer load_balancer(2);
    const auto worker_id = load_balancer.chooseWorker(tuple);
    if (worker_id >= 2) {
        return 1;
    }

    ThreadSafeQueue<RawPacket> fast_path_queue_a;
    ThreadSafeQueue<RawPacket> fast_path_queue_b;
    std::vector<ThreadSafeQueue<RawPacket>*> fast_path_queues{
        &fast_path_queue_a,
        &fast_path_queue_b,
    };
    RawPacket empty_packet;
    if (!load_balancer.dispatch(empty_packet, fast_path_queues)) {
        return 1;
    }
    if (load_balancer.stats().packets_seen != 1 ||
        load_balancer.stats().packets_dispatched != 1 ||
        load_balancer.stats().invalid_packets != 1) {
        return 1;
    }

    RawPacket queued_packet;
    if (!fast_path_queue_a.pop(queued_packet)) {
        return 1;
    }

    ThreadSafeQueue<int> queue;
    if (!queue.push(42)) {
        return 1;
    }

    int value = 0;
    if (!queue.pop(value) || value != 42) {
        return 1;
    }

    queue.close();
    if (queue.pop(value)) {
        return 1;
    }

    RuleManager rules;
    rules.blockApplication(AppType::YOUTUBE);
    if (rules.empty()) {
        return 1;
    }

    FastPathWorker fast_path_worker(1, rules);
    RawPacket forwarded_packet;
    if (!fast_path_worker.process(empty_packet, forwarded_packet)) {
        return 1;
    }
    if (fast_path_worker.stats().worker_id != 1 ||
        fast_path_worker.stats().packets_seen != 1 ||
        fast_path_worker.stats().invalid_packets != 1 ||
        fast_path_worker.stats().packets_forwarded != 1) {
        return 1;
    }

    RuleManager unknown_block_rules;
    unknown_block_rules.blockApplication(AppType::UNKNOWN);
    FastPathWorker blocking_fast_path_worker(2, unknown_block_rules);
    if (blocking_fast_path_worker.process(empty_packet, forwarded_packet)) {
        return 1;
    }
    if (blocking_fast_path_worker.stats().packets_dropped != 1) {
        return 1;
    }

    std::string rule_error;
    if (!rules.addCommandLineRule("--block-ip", "192.168.1.50", &rule_error)) {
        return 1;
    }

    if (!rules.addCommandLineRule("--block-domain", "FACEBOOK", &rule_error)) {
        return 1;
    }

    if (rules.addCommandLineRule("--block-app", "made-up-app", &rule_error) || rule_error.empty()) {
        return 1;
    }

    Flow ip_blocked_flow;
    if (!parseIPv4Address("192.168.1.50", ip_blocked_flow.tuple.src_ip)) {
        return 1;
    }
    if (!rules.shouldBlock(ip_blocked_flow)) {
        return 1;
    }

    Flow app_blocked_flow;
    app_blocked_flow.app_type = AppType::YOUTUBE;
    if (!rules.shouldBlock(app_blocked_flow)) {
        return 1;
    }

    Flow domain_blocked_flow;
    domain_blocked_flow.domain = "static.Facebook.com";
    if (!rules.shouldBlock(domain_blocked_flow)) {
        return 1;
    }

    Flow allowed_flow;
    allowed_flow.app_type = AppType::GITHUB;
    allowed_flow.domain = "github.com";
    if (rules.shouldBlock(allowed_flow)) {
        return 1;
    }

    PacketParser parser;
    RawPacket packet;
    const ParsedPacket parsed = parser.parse(packet);
    if (parsed.valid) {
        return 1;
    }

    SNIExtractor sni_extractor;
    const std::string domain = "www.youtube.com";
    auto tls_payload = makeClientHelloWithSni(domain);
    const auto extracted_sni = sni_extractor.extract(tls_payload.data(), tls_payload.size());
    if (!extracted_sni || *extracted_sni != domain) {
        return 1;
    }

    tls_payload.pop_back();
    if (sni_extractor.extract(tls_payload.data(), tls_payload.size())) {
        return 1;
    }

    HTTPHostExtractor http_host_extractor;
    const std::string http_request = "GET /watch HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n";
    const auto extracted_host = http_host_extractor.extract(
        reinterpret_cast<const std::uint8_t*>(http_request.data()),
        http_request.size());
    if (!extracted_host || *extracted_host != "example.com") {
        return 1;
    }

    const std::string mixed_case_request = "POST / HTTP/1.1\r\nhOsT:\tgithub.com \r\n\r\n";
    const auto mixed_case_host = http_host_extractor.extract(
        reinterpret_cast<const std::uint8_t*>(mixed_case_request.data()),
        mixed_case_request.size());
    if (!mixed_case_host || *mixed_case_host != "github.com") {
        return 1;
    }

    const std::string malformed_request = "NOTHTTP / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    if (http_host_extractor.extract(
            reinterpret_cast<const std::uint8_t*>(malformed_request.data()),
            malformed_request.size())) {
        return 1;
    }

    DpiEngineConfig config;
    DpiEngine engine(config);
    return engine.run();
}
