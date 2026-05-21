#pragma once

#include "types.h"

#include <fstream>
#include <string>

class PcapWriter {
public:
    PcapWriter() = default;
    explicit PcapWriter(const std::string& path);

    bool open(const std::string& path);
    bool open(const std::string& path, const PcapGlobalHeader& header);
    bool writePacket(const RawPacket& packet);
    void close();

    bool isOpen() const;
    const PcapGlobalHeader& globalHeader() const;
    const std::string& error() const;

private:
    std::ofstream output_;
    PcapGlobalHeader global_header_;
    std::string error_;
    bool opened_ = false;
};
