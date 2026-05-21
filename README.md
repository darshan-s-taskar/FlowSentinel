# FlowSentinel

FlowSentinel is an offline deep packet inspection simulator and security dashboard built in C++17. It reads classic PCAP files, parses Ethernet II / IPv4 / TCP / UDP traffic, extracts visible HTTP Host and TLS ClientHello SNI metadata, classifies application traffic, applies blocking rules, writes allowed packets to a filtered PCAP, and exports reports that can be viewed in a polished browser dashboard.

This project is designed to demonstrate systems programming fundamentals: binary file parsing, packet protocol decoding, bounds-safe payload inspection, flow tracking, multithreaded worker pipelines, rule-based filtering, JSON reporting, and frontend visualization without external runtime dependencies.

## Highlights

- Manual PCAP reader/writer with malformed-file validation.
- Bounds-safe Ethernet II, IPv4, TCP, UDP, HTTP Host, and TLS SNI parsing.
- Flow tracking with `FiveTuple` equality and hashing.
- Application classification for HTTP, HTTPS, DNS, Google, YouTube, Facebook, GitHub, TikTok, Instagram, Twitter/X, Netflix, and Unknown.
- Blocking rules for app name, source IPv4, and domain substring.
- Single-threaded engine for clarity and a multi-threaded engine for pipeline architecture.
- Thread-safe queues, load balancers, fast path workers, per-thread stats, and clean shutdown.
- JSON report export for dashboard integration.
- Static FlowSentinel dashboard built with vanilla HTML, CSS, and JavaScript.
- Synthetic PCAP generator using only the Python standard library.

## Architecture

```mermaid
flowchart TB
    subgraph Input["Input Layer"]
        A["input.pcap"]
        B["PCAP Reader<br/>global header + packet records"]
    end

    subgraph Decode["Packet Decode Layer"]
        C["Packet Parser"]
        D["Ethernet II"]
        E["IPv4"]
        F["TCP / UDP"]
        G["FiveTuple<br/>src/dst IP, ports, protocol"]
    end

    subgraph Inspect["Inspection Layer"]
        H["Payload Inspector"]
        I["HTTP Host"]
        J["TLS ClientHello SNI"]
        K["Application Classifier"]
    end

    subgraph Policy["Policy Layer"]
        L["Rule Manager"]
        M["Block by App"]
        N["Block by Source IP"]
        O["Block by Domain"]
    end

    subgraph Output["Output + Reporting"]
        P["PCAP Writer"]
        Q["output.pcap"]
        R["Console Report"]
        S["JSON Report"]
        T["FlowSentinel Dashboard"]
    end

    A --> B --> C
    C --> D --> E --> F --> G
    F --> H
    H --> I --> K
    H --> J --> K
    G --> K
    K --> L
    L --> M
    L --> N
    L --> O
    L -->|forward| P --> Q
    L -->|drop| R
    K --> R
    R --> S --> T
```

## Multi-Threaded Pipeline

```mermaid
flowchart LR
    A["Reader Thread<br/>reads PCAP packets"] --> B["LB Queue 0"]
    A --> C["LB Queue 1"]

    B --> D["Load Balancer 0"]
    C --> E["Load Balancer 1"]

    D --> F["Fast Path 0<br/>flow table + parser + rules"]
    D --> G["Fast Path 1<br/>flow table + parser + rules"]
    E --> F
    E --> G

    F --> H["Writer Queue"]
    G --> H
    H --> I["Writer Thread<br/>writes forwarded packets"]
    I --> J["Filtered output.pcap"]

    F --> K["Per-thread stats"]
    G --> K
    D --> K
    E --> K
    A --> K
    I --> K
```

The load balancer dispatches packets with `hash(FiveTuple) % fast_path_count`, keeping packets from the same flow on the same Fast Path worker. Each Fast Path owns its flow table, which avoids shared flow-state contention.

## Project Layout

```text
include/               Public C++ headers
src/                   Engine implementation and CLI entry points
tests/                 Smoke tests
dashboard/             Static FlowSentinel dashboard
docs/DPI_SPEC.md       Original project specification
generate_test_pcap.py  Synthetic PCAP generator
CMakeLists.txt         Build configuration
```

## Build

Requirements:

- CMake 3.16+
- C++17 compiler
- Python 3

From the project root:

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build
```

Windows executables:

```text
build\dpi_simple.exe
build\dpi_engine.exe
build\dpi_tests.exe
```

Linux/macOS executables:

```text
build/dpi_simple
build/dpi_engine
build/dpi_tests
```

## Generate Test Traffic

```sh
python generate_test_pcap.py
```

This creates `test_dpi.pcap` with DNS traffic, HTTP Host traffic, TLS ClientHello SNI traffic, and one unknown TCP packet.

## CLI Usage

Single-threaded engine:

```text
dpi_simple input.pcap output.pcap [options]
```

Multi-threaded engine:

```text
dpi_engine input.pcap output.pcap [options]
```

Options:

```text
--block-app NAME        Drop flows classified as NAME
--block-ip IPV4         Drop flows from source IPv4 address
--block-domain TEXT     Drop flows whose detected domain contains TEXT
--report-json PATH      Write the final report as JSON
--lbs N                 Number of load balancer threads, dpi_engine only
--fps N                 Number of fast path worker threads, dpi_engine only
```

Supported app names include `HTTP`, `HTTPS`, `DNS`, `Google`, `YouTube`, `Facebook`, `GitHub`, `TikTok`, `Instagram`, `Twitter/X`, `Netflix`, and `Unknown`. Domain matching is case-insensitive substring matching.

## Simple vs Multi-Threaded Engine

`dpi_simple` is the easy-to-read reference path. It processes each packet in one loop: read, parse, inspect, classify, apply rules, write or drop, then update stats.

`dpi_engine` uses a producer-consumer pipeline. The reader feeds load balancer queues, load balancers preserve flow affinity, Fast Path workers parse and classify traffic using private flow tables, and the writer drains allowed packets to the output PCAP. The final report includes aggregate totals and per-thread stats.

## Example Commands

Windows PowerShell:

```powershell
python generate_test_pcap.py

.\build\dpi_simple.exe test_dpi.pcap output_simple.pcap
.\build\dpi_simple.exe test_dpi.pcap output_block_youtube.pcap --block-app YouTube

.\build\dpi_engine.exe test_dpi.pcap output_mt.pcap --lbs 2 --fps 2
.\build\dpi_engine.exe test_dpi.pcap output_mt_blocked.pcap --block-app YouTube --block-domain facebook --lbs 2 --fps 2
```

Linux/macOS:

```sh
python generate_test_pcap.py

./build/dpi_simple test_dpi.pcap output_simple.pcap
./build/dpi_simple test_dpi.pcap output_block_youtube.pcap --block-app YouTube

./build/dpi_engine test_dpi.pcap output_mt.pcap --lbs 2 --fps 2
./build/dpi_engine test_dpi.pcap output_mt_blocked.pcap --block-app YouTube --block-domain facebook --lbs 2 --fps 2
```

## JSON Report Export

Both engines can export a structured report:

```powershell
.\build\dpi_simple.exe test_dpi.pcap output_simple.pcap --report-json simple_report.json

.\build\dpi_engine.exe test_dpi.pcap output_mt.pcap --block-app YouTube --block-domain facebook --lbs 2 --fps 2 --report-json mt_report.json
```

The JSON report includes:

- input and output file names
- packet and byte totals
- TCP and UDP counts
- forwarded and dropped packet counts
- active blocking rules
- application breakdown
- detected domains
- thread stats for the multi-threaded engine

## Dashboard

The FlowSentinel dashboard is a dependency-free static UI in `dashboard/`. It loads `dashboard/sample_report.json` by default and can load any generated JSON report through the `Load JSON` control.

Start the dashboard:

```powershell
cd dashboard
python -m http.server 8080
```

Open:

```text
http://localhost:8080
```

The dashboard shows core packet metrics, forwarded vs blocked traffic, application breakdown, detected domains, active rules, and thread stats when present.

## Sample Report Output

```text
DPI ENGINE REPORT
=================
Input file: test_dpi.pcap
Output file: output_mt_blocked.pcap

Total packets:      8
Total bytes:        946
TCP packets:        7
UDP packets:        1
Forwarded packets:  6
Dropped packets:    2

Active rules:
  Blocked apps: YouTube
  Blocked domains: facebook

Detected domains:
  example.com -> HTTP
  github.com -> GitHub
  www.facebook.com -> Facebook
  www.google.com -> Google
  www.tiktok.com -> TikTok
  www.youtube.com -> YouTube
```

## What This Demonstrates

- Low-level binary parsing without relying on libpcap.
- Defensive parsing for malformed and truncated packets.
- Clear data modeling with `RawPacket`, `ParsedPacket`, `FiveTuple`, flow records, and stats.
- Practical concurrency using blocking queues and deterministic shutdown.
- Flow-affinity routing across worker threads.
- Separation between packet I/O, parsing, inspection, policy, engine orchestration, reporting, and UI.
- End-to-end verification with generated traffic, filtered PCAP outputs, JSON reports, and dashboard rendering.

## Limitations

- Offline PCAP only, no live capture.
- Classic PCAP only, no PCAPNG.
- Ethernet II and IPv4 only.
- TCP stream reassembly is not implemented.
- IPv6 is not implemented.
- QUIC/HTTP3 and TLS Encrypted ClientHello are not inspected.
- Flow matching uses the observed FiveTuple direction rather than bidirectional normalization.
- This is an educational simulator, not a production firewall.

## Future Improvements

- IPv6 and PCAPNG support.
- Bidirectional flow normalization.
- TCP stream reassembly for split HTTP/TLS metadata.
- QUIC Initial packet parsing.
- Config-file based rules.
- Larger synthetic traffic sets and benchmark mode.
- Dashboard comparison mode for before/after blocking runs.
- Export options for CSV or richer event-level JSON.
