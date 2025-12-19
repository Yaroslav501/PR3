// include/parsers/SyslogParser.hpp
#pragma once
#include "../common.hpp"
#include <string>
#include <optional>

using namespace std;

class SyslogParser {
public:
    static optional<SecurityEvent> parse(const string& line, const string& hostname, const string& source);
};
