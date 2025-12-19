// include/LogCollector.hpp
#pragma once
#include <string>
#include <vector>
#include <thread>
#include <functional>
#include <filesystem>
#include "common.hpp"
#include "FilePositionTracker.hpp"
#include "EventFilter.hpp"
#include "ConfigManager.hpp"

using namespace std;
namespace fs = std::filesystem;

class LogCollector {
public:
    using EventCallback = std::function<void(const SecurityEvent&)>;

    LogCollector(
        const std::string& hostname,
        const EventCallback& callback,
        const ConfigManager::Sources& sources,
        const EventFilter::Config& filterConfig
    );
    ~LogCollector();

    void startMonitoring();
    void stop();

private:
    bool running_ = false;
    std::string hostname_;
    EventCallback callback_;
    FilePositionTracker tracker_;
    ConfigManager::Sources sources_;
    EventFilter filter_;
    std::vector<fs::path> watchedPaths_;
    int inotifyFd_ = -1;
    std::thread monitorThread_;

    void addAuditdSource();
    void addSyslogSource();
    void addAuthLogSource();
    void addBashHistorySources();

    void registerWatch(const fs::path& path);
    void monitorLoop();
    void handleInotifyEvent(const struct inotify_event* event);
    void processFile(const fs::path& path, const std::string& sourceType, const std::string& username = "unknown");
};
