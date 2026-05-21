#!/usr/bin/env python3
"""Generate a small synthetic PCAP for the DPI engine."""

import socket
import struct
from pathlib import Path


PCAP_MAGIC = 0xA1B2C3D4
PCAP_VERSION_MAJOR = 2
PCAP_VERSION_MINOR = 4
SNAPLEN = 65535
LINKTYPE_ETHERNET = 1

ETHERTYPE_IPV4 = 0x0800
PROTO_TCP = 6
PROTO_UDP = 17

SRC_MAC = bytes.fromhex("02 00 00 00 00 01")
DST_MAC = bytes.fromhex("02 00 00 00 00 02")


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"

    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) + data[index + 1]
        total = (total & 0xFFFF) + (total >> 16)

    return (~total) & 0xFFFF


def ipv4_bytes(address: str) -> bytes:
    return socket.inet_aton(address)


def ethernet_frame(ip_packet: bytes) -> bytes:
    return DST_MAC + SRC_MAC + struct.pack("!H", ETHERTYPE_IPV4) + ip_packet


def ipv4_packet(src_ip: str, dst_ip: str, protocol: int, payload: bytes, ident: int) -> bytes:
    version_ihl = 0x45
    total_length = 20 + len(payload)
    flags_fragment = 0x4000
    ttl = 64
    src = ipv4_bytes(src_ip)
    dst = ipv4_bytes(dst_ip)

    header_without_checksum = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl,
        0,
        total_length,
        ident & 0xFFFF,
        flags_fragment,
        ttl,
        protocol,
        0,
        src,
        dst,
    )

    header_checksum = checksum(header_without_checksum)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl,
        0,
        total_length,
        ident & 0xFFFF,
        flags_fragment,
        ttl,
        protocol,
        header_checksum,
        src,
        dst,
    )
    return header + payload


def tcp_segment(src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes, seq: int) -> bytes:
    data_offset = 5 << 4
    flags = 0x18
    window = 64240
    header_without_checksum = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq,
        0,
        data_offset,
        flags,
        window,
        0,
        0,
    )

    pseudo_header = (
        ipv4_bytes(src_ip)
        + ipv4_bytes(dst_ip)
        + struct.pack("!BBH", 0, PROTO_TCP, len(header_without_checksum) + len(payload))
    )
    tcp_checksum = checksum(pseudo_header + header_without_checksum + payload)

    header = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq,
        0,
        data_offset,
        flags,
        window,
        tcp_checksum,
        0,
    )
    return header + payload


def udp_segment(src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    header_without_checksum = struct.pack("!HHHH", src_port, dst_port, length, 0)
    pseudo_header = ipv4_bytes(src_ip) + ipv4_bytes(dst_ip) + struct.pack("!BBH", 0, PROTO_UDP, length)
    udp_checksum = checksum(pseudo_header + header_without_checksum + payload)
    if udp_checksum == 0:
        udp_checksum = 0xFFFF

    return struct.pack("!HHHH", src_port, dst_port, length, udp_checksum) + payload


def dns_query_payload(domain: str) -> bytes:
    labels = domain.split(".")
    question = b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels)
    question += b"\x00"
    return (
        struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        + question
        + struct.pack("!HH", 1, 1)
    )


def http_request_payload(host: str) -> bytes:
    return (
        f"GET /index.html HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: dpi-generator/1.0\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")


def tls_client_hello_payload(domain: str) -> bytes:
    hostname = domain.encode("ascii")

    server_name = b"\x00" + struct.pack("!H", len(hostname)) + hostname
    server_name_list = struct.pack("!H", len(server_name)) + server_name
    sni_extension = struct.pack("!HH", 0x0000, len(server_name_list)) + server_name_list

    extensions = sni_extension
    body = (
        struct.pack("!H", 0x0303)
        + bytes(range(32))
        + b"\x00"
        + struct.pack("!H", 2)
        + struct.pack("!H", 0x1301)
        + b"\x01\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )

    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake


def tcp_ipv4_frame(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
    seq: int,
    ident: int,
) -> bytes:
    tcp = tcp_segment(src_ip, dst_ip, src_port, dst_port, payload, seq)
    return ethernet_frame(ipv4_packet(src_ip, dst_ip, PROTO_TCP, tcp, ident))


def udp_ipv4_frame(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
    ident: int,
) -> bytes:
    udp = udp_segment(src_ip, dst_ip, src_port, dst_port, payload)
    return ethernet_frame(ipv4_packet(src_ip, dst_ip, PROTO_UDP, udp, ident))


def build_packets() -> list[bytes]:
    packets: list[bytes] = []
    client_ip = "10.0.0.10"

    packets.append(
        udp_ipv4_frame(
            client_ip,
            "8.8.8.8",
            53000,
            53,
            dns_query_payload("example.com"),
            1,
        )
    )

    packets.append(
        tcp_ipv4_frame(
            client_ip,
            "93.184.216.34",
            50000,
            80,
            http_request_payload("example.com"),
            1000,
            2,
        )
    )

    tls_domains = [
        ("www.youtube.com", "142.250.190.14"),
        ("www.facebook.com", "157.240.22.35"),
        ("www.google.com", "142.250.190.4"),
        ("github.com", "140.82.112.4"),
        ("www.tiktok.com", "23.48.104.74"),
    ]

    for index, (domain, dst_ip) in enumerate(tls_domains, start=3):
        packets.append(
            tcp_ipv4_frame(
                client_ip,
                dst_ip,
                50000 + index,
                443,
                tls_client_hello_payload(domain),
                1000 + index,
                index,
            )
        )

    packets.append(
        tcp_ipv4_frame(
            client_ip,
            "203.0.113.20",
            50100,
            9000,
            b"\x01\x02opaque application bytes",
            2000,
            20,
        )
    )

    return packets


def write_pcap(path: Path, packets: list[bytes]) -> None:
    with path.open("wb") as output:
        output.write(
            struct.pack(
                "<IHHIIII",
                PCAP_MAGIC,
                PCAP_VERSION_MAJOR,
                PCAP_VERSION_MINOR,
                0,
                0,
                SNAPLEN,
                LINKTYPE_ETHERNET,
            )
        )

        for index, packet in enumerate(packets):
            output.write(struct.pack("<IIII", index, index * 1000, len(packet), len(packet)))
            output.write(packet)


def main() -> int:
    output_path = Path("test_dpi.pcap")
    packets = build_packets()
    write_pcap(output_path, packets)
    print(f"Wrote {output_path} with {len(packets)} packets.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
