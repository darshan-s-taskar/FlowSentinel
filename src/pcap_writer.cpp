#include "pcap_writer.h"

#include <array>
#include <ios>

namespace {

void writeUInt16(std::ofstream& output, std::uint16_t value) {
    const std::array<unsigned char, 2> bytes{
        static_cast<unsigned char>(value & 0xffU),
        static_cast<unsigned char>((value >> 8U) & 0xffU),
    };
    output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}

void writeUInt32(std::ofstream& output, std::uint32_t value) {
    const std::array<unsigned char, 4> bytes{
        static_cast<unsigned char>(value & 0xffU),
        static_cast<unsigned char>((value >> 8U) & 0xffU),
        static_cast<unsigned char>((value >> 16U) & 0xffU),
        static_cast<unsigned char>((value >> 24U) & 0xffU),
    };
    output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}

bool writeGlobalHeader(std::ofstream& output, const PcapGlobalHeader& header) {
    writeUInt32(output, header.magic_number);
    writeUInt16(output, header.version_major);
    writeUInt16(output, header.version_minor);
    writeUInt32(output, static_cast<std::uint32_t>(header.thiszone));
    writeUInt32(output, header.sigfigs);
    writeUInt32(output, header.snaplen);
    writeUInt32(output, header.network);
    return static_cast<bool>(output);
}

} // namespace

PcapWriter::PcapWriter(const std::string& path) {
    open(path);
}

bool PcapWriter::open(const std::string& path) {
    return open(path, makeDefaultPcapGlobalHeader());
}

bool PcapWriter::open(const std::string& path, const PcapGlobalHeader& header) {
    close();

    if (!isSupportedPcapGlobalHeader(header, &error_)) {
        return false;
    }

    output_.open(path, std::ios::binary);
    if (!output_) {
        error_ = "Could not open output PCAP: " + path;
        opened_ = false;
        return false;
    }

    global_header_ = header;
    if (!writeGlobalHeader(output_, global_header_)) {
        error_ = "Could not write PCAP global header: " + path;
        close();
        return false;
    }

    error_.clear();
    opened_ = true;
    return true;
}

bool PcapWriter::writePacket(const RawPacket& packet) {
    if (!opened_) {
        error_ = "PCAP writer is not open.";
        return false;
    }

    if (packet.data.size() > kPcapMaxPacketSize ||
        packet.data.size() > global_header_.snaplen) {
        error_ = "Refusing to write packet: captured length exceeds supported bounds.";
        return false;
    }

    PcapPacketHeader header = packet.header;
    header.incl_len = static_cast<std::uint32_t>(packet.data.size());
    if (header.orig_len < header.incl_len) {
        header.orig_len = header.incl_len;
    }

    writeUInt32(output_, header.ts_sec);
    writeUInt32(output_, header.ts_usec);
    writeUInt32(output_, header.incl_len);
    writeUInt32(output_, header.orig_len);

    if (!packet.data.empty()) {
        output_.write(
            reinterpret_cast<const char*>(packet.data.data()),
            static_cast<std::streamsize>(packet.data.size()));
    }

    if (!output_) {
        error_ = "Could not write packet to PCAP output.";
        return false;
    }

    error_.clear();
    return true;
}

void PcapWriter::close() {
    if (output_.is_open()) {
        output_.close();
    }
    opened_ = false;
}

bool PcapWriter::isOpen() const {
    return opened_;
}

const PcapGlobalHeader& PcapWriter::globalHeader() const {
    return global_header_;
}

const std::string& PcapWriter::error() const {
    return error_;
}
