// include/MessageBuffer.hpp
#pragma once
#include <vector>
#include <string>
#include <mutex>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include "common.hpp"

using json = nlohmann::json;
using namespace std;

class MessageBuffer {
public:
    explicit MessageBuffer(size_t memoryCapacity = 100, const string& diskPath = "buffer_overflow.json");
    ~MessageBuffer();

    // Добавляем событие в буфер
    void push(const SecurityEvent& event);

    // Извлекаем все события
    std::vector<SecurityEvent> drain();

    // Возвращаем общее число событий
    size_t size() const;

private:
    void flushToDisk(const SecurityEvent& event);
    void loadFromDisk();

    // Параметры
    const size_t memoryCapacity_;
    const filesystem::path diskPath_;

    // Данные
    std::vector<SecurityEvent> ringBuffer_;
    size_t writeIndex_ = 0;
    bool full_ = false;

    size_t diskCount_ = 0;

    mutable std::mutex mutex_;
};
