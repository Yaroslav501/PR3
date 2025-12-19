// include/common.hpp
#pragma once
#include <string>
#include <nlohmann/json.hpp>

using json = nlohmann::json;
using namespace std;

struct SecurityEvent {
    string timestamp;
    string hostname;
    string source;
    string event_type;
    string severity;
    string user;
    string process;
    string command;
    string raw_log;

    json toJSON() const;
};
