#pragma once

#include "rule_manager.h"
#include "types.h"

#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <ostream>
#include <string>
#include <unordered_map>
#include <vector>

namespace json_report {

inline void indent(std::ostream& output, int spaces) {
    for (int index = 0; index < spaces; ++index) {
        output.put(' ');
    }
}

inline std::string escape(const std::string& value) {
    std::string escaped;
    escaped.reserve(value.size() + 8);

    for (const unsigned char ch : value) {
        switch (ch) {
        case '"':
            escaped += "\\\"";
            break;
        case '\\':
            escaped += "\\\\";
            break;
        case '\b':
            escaped += "\\b";
            break;
        case '\f':
            escaped += "\\f";
            break;
        case '\n':
            escaped += "\\n";
            break;
        case '\r':
            escaped += "\\r";
            break;
        case '\t':
            escaped += "\\t";
            break;
        default:
            if (ch < 0x20U) {
                static constexpr char digits[] = "0123456789abcdef";
                escaped += "\\u00";
                escaped.push_back(digits[(ch >> 4U) & 0x0fU]);
                escaped.push_back(digits[ch & 0x0fU]);
            } else {
                escaped.push_back(static_cast<char>(ch));
            }
            break;
        }
    }

    return escaped;
}

inline void writeString(std::ostream& output, const std::string& value) {
    output << '"' << escape(value) << '"';
}

inline std::vector<AppType> sortedApplications(const std::unordered_map<AppType, std::uint64_t>& counts) {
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

inline void writeActiveRules(std::ostream& output, const RuleManager& rules, int spaces) {
    indent(output, spaces);
    output << "\"active_rules\": {\n";

    indent(output, spaces + 2);
    output << "\"blocked_ips\": [";
    std::vector<std::uint32_t> ips(rules.blockedSourceIps().begin(), rules.blockedSourceIps().end());
    std::sort(ips.begin(), ips.end());
    for (std::size_t index = 0; index < ips.size(); ++index) {
        if (index > 0) {
            output << ", ";
        }
        writeString(output, ipToString(ips[index]));
    }
    output << "],\n";

    indent(output, spaces + 2);
    output << "\"blocked_apps\": [";
    std::vector<AppType> apps(rules.blockedApplications().begin(), rules.blockedApplications().end());
    std::sort(apps.begin(), apps.end(), [](AppType lhs, AppType rhs) {
        return appTypeToString(lhs) < appTypeToString(rhs);
    });
    for (std::size_t index = 0; index < apps.size(); ++index) {
        if (index > 0) {
            output << ", ";
        }
        writeString(output, appTypeToString(apps[index]));
    }
    output << "],\n";

    indent(output, spaces + 2);
    output << "\"blocked_domains\": [";
    for (std::size_t index = 0; index < rules.blockedDomains().size(); ++index) {
        if (index > 0) {
            output << ", ";
        }
        writeString(output, rules.blockedDomains()[index]);
    }
    output << "]\n";

    indent(output, spaces);
    output << '}';
}

inline void writeApplicationBreakdown(
    std::ostream& output,
    const std::unordered_map<AppType, std::uint64_t>& counts,
    int spaces) {
    indent(output, spaces);
    output << "\"application_breakdown\": {\n";

    const auto apps = sortedApplications(counts);
    for (std::size_t index = 0; index < apps.size(); ++index) {
        indent(output, spaces + 2);
        writeString(output, appTypeToString(apps[index]));
        output << ": " << counts.at(apps[index]);
        if (index + 1 < apps.size()) {
            output << ',';
        }
        output << '\n';
    }

    indent(output, spaces);
    output << '}';
}

template <typename DomainMap>
void writeDetectedDomains(std::ostream& output, const DomainMap& domains, int spaces) {
    indent(output, spaces);
    output << "\"detected_domains\": [\n";

    std::size_t index = 0;
    for (const auto& entry : domains) {
        indent(output, spaces + 2);
        output << "{ \"domain\": ";
        writeString(output, entry.first);
        output << ", \"app\": ";
        writeString(output, appTypeToString(entry.second));
        output << " }";
        if (++index < domains.size()) {
            output << ',';
        }
        output << '\n';
    }

    indent(output, spaces);
    output << ']';
}

} // namespace json_report
