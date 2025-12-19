// include/EventFilter.hpp
#pragma once
#include <vector>
#include <string>
#include <unordered_set>
#include <nlohmann/json.hpp>
#include "common.hpp"

using namespace std;
using json = nlohmann::json;

class EventFilter {
public:
    struct Config {
        unordered_set<string> excludeEventTypes;
        unordered_set<string> excludeProcesses;
        string minSeverity = "low"; // "low", "medium", "high"
    };

    explicit EventFilter(const Config& config);

    // Если событие должно быть отправлено
    bool shouldForward(const SecurityEvent& event) const;

private:
    Config config_;
    int severityToInt(const string& severity) const;
};
