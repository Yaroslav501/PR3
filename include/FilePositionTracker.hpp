// include/FilePositionTracker.hpp
#pragma once
#include <string>
#include <unordered_map>
#include <filesystem>
#include <nlohmann/json.hpp>

using json = nlohmann::json;
using namespace std;

class FilePositionTracker {
public:
    explicit FilePositionTracker(const std::filesystem::path& stateFile = "agent_state.json");
    ~FilePositionTracker();

    off_t getPosition(const string& path) const;
    void setPosition(const string& path, off_t pos);
    void save();
    void load();

private:
    std::filesystem::path stateFile_;
    std::unordered_map<string, off_t> positions_;
};
