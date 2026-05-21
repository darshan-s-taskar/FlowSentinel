#pragma once

#include "types.h"

class PacketParser {
public:
    ParsedPacket parse(const RawPacket& packet) const;
    AppType classifyByPort(const ParsedPacket& packet) const;
};
