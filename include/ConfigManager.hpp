// include/ConfigManager.hpp
#pragma once
#include <string>
#include <filesystem>
#include <unordered_set>
#include <nlohmann/json.hpp>
#include "EventFilter.hpp"
#include "Sender.hpp"

using namespace std;
namespace fs = std::filesystem;
using json = nlohmann::json;

class ConfigManager {
public:
    struct Sources {
        bool auditd = false;
        bool syslog = false;
        bool auth = false;
        bool bash_history = false;
    };

    explicit ConfigManager(const fs::path& configPath = "config.json");

    Sources getSources() const { return sources_; }
    EventFilter::Config getFilterConfig() const { return filterConfig_; }
    Sender::Config getSenderConfig() const { return senderConfig_; }
    int getSendInterval() const { return sendInterval_; }

private:
    void loadConfig(const fs::path& path);

    int sendInterval_ = 30;
    size_t batchSize_ = 100;
    Sources sources_;
    EventFilter::Config filterConfig_;
    Sender::Config senderConfig_;
};
