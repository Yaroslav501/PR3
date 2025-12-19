// include/parsers/AuditdLogParser.hpp
#pragma once
#include "../common.hpp"
#include <string>
#include <optional>
#include <regex>

using namespace std;

class AuditdLogParser {
public:
    static optional<SecurityEvent> parse(const string& line, const string& hostname);
};
