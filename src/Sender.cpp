// src/Sender.cpp
#include "../include/Sender.hpp"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <cstring>
#include <iostream>
#include <sstream>
#include <chrono>
#include <thread>

using namespace std;
using json = nlohmann::json;

// Инициализируем конфиг и гибридный буфер
Sender::Sender(const Sender::Config& config)
    : config_(config), buffer_(100, "sender_buffer_overflow.json") {}

Sender::~Sender() {
    disconnect();
}

// Добавляем событие в буфер с защитой от потоков
void Sender::addEvent(const SecurityEvent& event) {
    buffer_.push(event);
}

bool Sender::isConnected() const {
    return sockfd_ >= 0;
}

bool Sender::connectToServer() {
    if (isConnected()) return true;

    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        cerr << "[Sender] Failed to create socket\n";
        return false;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(config_.port);
    if (inet_pton(AF_INET, config_.host.c_str(), &addr.sin_addr) <= 0) {
        cerr << "[Sender] Invalid server address: " << config_.host << "\n";
        close(sockfd);
        return false;
    }

    if (connect(sockfd, (sockaddr*)&addr, sizeof(addr)) < 0) {
        cerr << "[Sender] Connection failed to " << config_.host << ":" << config_.port << "\n";
        close(sockfd);
        return false;
    }

    sockfd_ = sockfd;
    cout << "[Sender] Connected to " << config_.host << ":" << config_.port << "\n";
    return true;
}

void Sender::disconnect() {
    lock_guard<mutex> lock(socketMutex_);
    if (sockfd_ >= 0) {
        close(sockfd_);
        sockfd_ = -1;
    }
}

// Отправляем json по сокету
bool Sender::sendJson(const json& msg) {
    lock_guard<mutex> lock(socketMutex_);
    string jsonStr = msg.dump() + "\n";
    const char* data = jsonStr.c_str();
    size_t total = jsonStr.size();
    size_t sent = 0;
    while (sent < total) {
        ssize_t bytes = write(sockfd_, data + sent, total - sent);
        if (bytes <= 0) {
            cerr << "[Sender] Write failed\n";
            disconnect();
            return false;
        }
        sent += bytes;
    }
    return true;
}

// Формируем текущую временную метку
string Sender::getCurrentTimestamp() {
    auto now = chrono::system_clock::now();
    time_t tt = chrono::system_clock::to_time_t(now);
    tm tm_info;
    gmtime_r(&tt, &tm_info);
    ostringstream oss;
    oss << put_time(&tm_info, "%FT%T") << "Z";
    return oss.str();
}

// Отправляем все накопленные события пакетом
bool Sender::sendBatch() {
    if (buffer_.size() == 0) return true;

    if (!isConnected() && !connectToServer()) {
        return false;
    }

    // Извлекаем все события из буфера
    auto events = buffer_.drain();

    // Формируем сообщение в формате агента
    json request;
    request["agent_id"] = config_.agentId;
    request["timestamp"] = getCurrentTimestamp();
    json eventsArray = json::array();
    for (const auto& ev : events) {
        eventsArray.push_back(ev.toJSON());
    }
    request["events"] = eventsArray;

    // Пытаемся отправить запрос
    if (!sendJson(request)) {
        cerr << "[Sender] Failed to send request — restoring events to buffer\n";
        // При ошибке — восстанавливаем события обратно в буфер
        for (const auto& ev : events) {
            buffer_.push(ev);
        }
        return false;
    }

    // Читаем ответ от сервера
    char buffer[8192];
    ssize_t bytes = read(sockfd_, buffer, sizeof(buffer) - 1);
    if (bytes <= 0) {
        cerr << "[Sender] Empty or failed response\n";
        disconnect();
        // Восстанавливаем события
        for (const auto& ev : events) {
            buffer_.push(ev);
        }
        return false;
    }
    buffer[bytes] = '\0';
    string responseStr(buffer);

    // Убираем завершающий перевод строки
    if (!responseStr.empty() && responseStr.back() == '\n')
        responseStr.pop_back();

    // Парсим ответ
    try {
        json response = json::parse(responseStr);
        if (response.contains("status") && response["status"] == "success") {
            return true;  // Буфер уже очищен
        } else {
            cerr << "[Sender] Server error: " << response.dump() << "\n";
            // Восстанавливаем
            for (const auto& ev : events) {
                buffer_.push(ev);
            }
            return false;
        }
    } catch (const exception& e) {
        cerr << "[Sender] Failed to parse server response: " << e.what() << "\n";
        cerr << "[Sender] Raw response: '" << responseStr << "'\n";
        // Восстанавливаем
        for (const auto& ev : events) {
            buffer_.push(ev);
        }
        return false;
    }
}
