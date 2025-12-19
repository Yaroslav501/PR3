// include/parsers/BashHistoryParser.hpp
#pragma once
#include "../common.hpp"
#include <string>
#include <optional>
#include <filesystem>

using namespace std;

class BashHistoryParser {
public:
    static optional<SecurityEvent> parseLine(
        const string& line,
        const string& hostname,
        const string& username,
        const filesystem::path& file_path
    );
};
