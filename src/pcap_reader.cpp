#include "pcap_reader.h"

#include <array>
#include <ios>

namespace {

std::uint16_t readUInt16(const std::array<unsigned char, 2>& bytes, bool big_endian) {
    if (big_endian) {
        return static_cast<std::uint16_t>((bytes[0] << 8U) | bytes[1]);
    }
    return static_cast<std::uint16_t>((bytes[1] << 8U) | bytes[0]);
}

std::uint32_t readUInt32(const std::array<unsigned char, 4>& bytes, bool big_endian) {
    if (big_endian) {
        return (static_cast<std::uint32_t>(bytes[0]) << 24U) |
            (static_cast<std::uint32_t>(bytes[1]) << 16U) |
            (static_cast<std::uint32_t>(bytes[2]) << 8U) |
            static_cast<std::uint32_t>(bytes[3]);
    }

    return (static_cast<std::uint32_t>(bytes[3]) << 24U) |
        (static_cast<std::uint32_t>(bytes[2]) << 16U) |
        (static_cast<std::uint32_t>(bytes[1]) << 8U) |
        static_cast<std::uint32_t>(bytes[0]);
}

bool readBytes(std::ifstream& input, unsigned char* destination, std::streamsize size) {
    input.read(reinterpret_cast<char*>(destination), size);
    return input.gcount() == size;
}

} // namespace

PcapReader::PcapReader(const std::string& path) {
    open(path);
}

bool PcapReader::open(const std::string& path) {
    close();

    input_.open(path, std::ios::binary);
    if (!input_) {
        error_ = "Could not open input PCAP: " + path;
        opened_ = false;
        return false;
    }

    std::array<unsigned char, 4> magic{};
    if (!readBytes(input_, magic.data(), static_cast<std::streamsize>(magic.size()))) {
        error_ = "Invalid PCAP file: missing global header.";
        close();
        return false;
    }

    const auto little_endian_magic = readUInt32(magic, false);
    const auto big_endian_magic = readUInt32(magic, true);

    if (little_endian_magic == kPcapMagicNumber) {
        big_endian_file_ = false;
    } else if (big_endian_magic == kPcapMagicNumber) {
        big_endian_file_ = true;
    } else {
        error_ = "Invalid PCAP file: unsupported magic number.";
        close();
        return false;
    }

    std::array<unsigned char, 2> two_bytes{};
    std::array<unsigned char, 4> four_bytes{};

    global_header_.magic_number = kPcapMagicNumber;

    if (!readBytes(input_, two_bytes.data(), static_cast<std::streamsize>(two_bytes.size()))) {
        error_ = "Invalid PCAP file: truncated version_major field.";
        close();
        return false;
    }
    global_header_.version_major = readUInt16(two_bytes, big_endian_file_);

    if (!readBytes(input_, two_bytes.data(), static_cast<std::streamsize>(two_bytes.size()))) {
        error_ = "Invalid PCAP file: truncated version_minor field.";
        close();
        return false;
    }
    global_header_.version_minor = readUInt16(two_bytes, big_endian_file_);

    if (!readBytes(input_, four_bytes.data(), static_cast<std::streamsize>(four_bytes.size()))) {
        error_ = "Invalid PCAP file: truncated thiszone field.";
        close();
        return false;
    }
    global_header_.thiszone = static_cast<std::int32_t>(readUInt32(four_bytes, big_endian_file_));

    if (!readBytes(input_, four_bytes.data(), static_cast<std::streamsize>(four_bytes.size()))) {
        error_ = "Invalid PCAP file: truncated sigfigs field.";
        close();
        return false;
    }
    global_header_.sigfigs = readUInt32(four_bytes, big_endian_file_);

    if (!readBytes(input_, four_bytes.data(), static_cast<std::streamsize>(four_bytes.size()))) {
        error_ = "Invalid PCAP file: truncated snaplen field.";
        close();
        return false;
    }
    global_header_.snaplen = readUInt32(four_bytes, big_endian_file_);

    if (!readBytes(input_, four_bytes.data(), static_cast<std::streamsize>(four_bytes.size()))) {
        error_ = "Invalid PCAP file: truncated network field.";
        close();
        return false;
    }
    global_header_.network = readUInt32(four_bytes, big_endian_file_);

    if (!isSupportedPcapGlobalHeader(global_header_, &error_)) {
        close();
        return false;
    }

    error_.clear();
    opened_ = true;
    return true;
}

bool PcapReader::readPacket(RawPacket& packet) {
    packet = RawPacket{};

    if (!opened_) {
        error_ = "PCAP reader is not open.";
        return false;
    }

    std::array<unsigned char, 4> field{};

    input_.read(reinterpret_cast<char*>(field.data()), static_cast<std::streamsize>(field.size()));
    if (input_.gcount() == 0 && input_.eof()) {
        error_.clear();
        return false;
    }

    if (input_.gcount() != static_cast<std::streamsize>(field.size())) {
        error_ = "Malformed PCAP packet header: truncated ts_sec field.";
        return false;
    }
    packet.header.ts_sec = readUInt32(field, big_endian_file_);

    if (!readBytes(input_, field.data(), static_cast<std::streamsize>(field.size()))) {
        error_ = "Malformed PCAP packet header: truncated ts_usec field.";
        return false;
    }
    packet.header.ts_usec = readUInt32(field, big_endian_file_);

    if (!readBytes(input_, field.data(), static_cast<std::streamsize>(field.size()))) {
        error_ = "Malformed PCAP packet header: truncated incl_len field.";
        return false;
    }
    packet.header.incl_len = readUInt32(field, big_endian_file_);

    if (!readBytes(input_, field.data(), static_cast<std::streamsize>(field.size()))) {
        error_ = "Malformed PCAP packet header: truncated orig_len field.";
        return false;
    }
    packet.header.orig_len = readUInt32(field, big_endian_file_);

    if (packet.header.incl_len > global_header_.snaplen ||
        packet.header.incl_len > kPcapMaxPacketSize) {
        error_ = "Malformed PCAP packet: captured length exceeds supported bounds.";
        return false;
    }

    if (packet.header.orig_len < packet.header.incl_len) {
        error_ = "Malformed PCAP packet: original length is smaller than captured length.";
        return false;
    }

    packet.data.resize(packet.header.incl_len);
    if (!packet.data.empty() &&
        !readBytes(input_, packet.data.data(), static_cast<std::streamsize>(packet.data.size()))) {
        error_ = "Malformed PCAP packet: truncated packet data.";
        packet = RawPacket{};
        return false;
    }

    error_.clear();
    return true;
}

void PcapReader::close() {
    if (input_.is_open()) {
        input_.close();
    }
    opened_ = false;
}

bool PcapReader::isOpen() const {
    return opened_;
}

const PcapGlobalHeader& PcapReader::globalHeader() const {
    return global_header_;
}

const std::string& PcapReader::error() const {
    return error_;
}
