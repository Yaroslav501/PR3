// include/Sender.hpp
#pragma once
#include <string>
#include <vector>
#include <mutex>
#include <nlohmann/json.hpp>
#include "../include/common.hpp"
#include "../include/MessageBuffer.hpp"

using namespace std;
using json = nlohmann::json;

class Sender {
public:
    struct Config {
        std::string host = "127.0.0.1";
        int port = 9090;
        std::string agentId = "default-agent";
    };

    explicit Sender(const Config& config);
    ~Sender();

    // Добавляем событие в буфер
    void addEvent(const SecurityEvent& event);

    // Отправляем все накопленные события
    bool sendBatch();

    // Если соединение активно
    bool isConnected() const;

private:
    Config config_;
    MessageBuffer buffer_;
    mutable std::mutex socketMutex_;
    int sockfd_ = -1;

    bool connectToServer();
    void disconnect();
    bool sendJson(const json& msg);
    std::string getCurrentTimestamp();
};
