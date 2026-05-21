#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

class SNIExtractor {
public:
    std::optional<std::string> extract(const std::uint8_t* payload, std::size_t length) const;
};

class HTTPHostExtractor {
public:
    std::optional<std::string> extract(const std::uint8_t* payload, std::size_t length) const;
};
