#pragma once

#include "types.h"

#include <fstream>
#include <string>

class PcapReader {
public:
    PcapReader() = default;
    explicit PcapReader(const std::string& path);

    bool open(const std::string& path);
    bool readPacket(RawPacket& packet);
    void close();

    bool isOpen() const;
    const PcapGlobalHeader& globalHeader() const;
    const std::string& error() const;

private:
    std::ifstream input_;
    PcapGlobalHeader global_header_;
    std::string error_;
    bool opened_ = false;
    bool big_endian_file_ = false;
};
