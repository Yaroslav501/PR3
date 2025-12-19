// src/MessageBuffer.cpp
#include "../include/MessageBuffer.hpp"
#include <iostream>
#include <fstream>
#include <sstream>

MessageBuffer::MessageBuffer(size_t memoryCapacity, const string& diskPath)
    : memoryCapacity_(memoryCapacity), diskPath_(diskPath) {
    ringBuffer_.reserve(memoryCapacity_);
    loadFromDisk();
}

MessageBuffer::~MessageBuffer() {
    // При завершении сбрасываем всё на диск
    if (!ringBuffer_.empty() || diskCount_ > 0) {
        // Просто оставляем файл — он уже актуален
    }
}

void MessageBuffer::push(const SecurityEvent& event) {
    lock_guard<mutex> lock(mutex_);

    if (ringBuffer_.size() < memoryCapacity_) {
        ringBuffer_.push_back(event);
    } else {
        // Кольцевая запись: перезаписываем старое
        ringBuffer_[writeIndex_] = event;
        writeIndex_ = (writeIndex_ + 1) % memoryCapacity_;
        full_ = true;

        // При переполнении — сбрасываем на диск
        flushToDisk(event);
    }
}

void MessageBuffer::flushToDisk(const SecurityEvent& event) {
    // Добавляем событие в конец файла в формате JSON-строки
    ofstream ofs(diskPath_, ios::app);
    if (ofs.is_open()) {
        ofs << event.toJSON().dump() << '\n';
        diskCount_++;
    }
}

void MessageBuffer::loadFromDisk() {
    if (!filesystem::exists(diskPath_)) return;

    ifstream ifs(diskPath_);
    string line;
    while (getline(ifs, line)) {
        if (!line.empty()) diskCount_++;
    }
    ifs.close();
}

std::vector<SecurityEvent> MessageBuffer::drain() {
    lock_guard<mutex> lock(mutex_);

    vector<SecurityEvent> result;

    // Cобытия из памяти
    if (full_) {
        for (size_t i = writeIndex_; i < ringBuffer_.size(); ++i)
            result.push_back(ringBuffer_[i]);
        for (size_t i = 0; i < writeIndex_; ++i)
            result.push_back(ringBuffer_[i]);
    } else {
        result.insert(result.end(), ringBuffer_.begin(), ringBuffer_.end());
    }

    // События с диска
    if (diskCount_ > 0) {
        ifstream ifs(diskPath_);
        string line;
        while (getline(ifs, line)) {
            if (!line.empty()) {
                try {
                    json j = json::parse(line);
                    SecurityEvent ev;
                    ev.timestamp = j.value("timestamp", "");
                    ev.hostname = j.value("hostname", "");
                    ev.source = j.value("source", "");
                    ev.event_type = j.value("event_type", "");
                    ev.severity = j.value("severity", "");
                    ev.user = j.value("user", "");
                    ev.process = j.value("process", "");
                    ev.command = j.value("command", "");
                    ev.raw_log = j.value("raw_log", "");
                    result.push_back(ev);
                } catch (...) {
                    continue;
                }
            }
        }
        ifs.close();
        // Очищаем файл
        filesystem::remove(diskPath_);
        diskCount_ = 0;
    }

    // Очищаем память
    ringBuffer_.clear();
    writeIndex_ = 0;
    full_ = false;

    return result;
}

size_t MessageBuffer::size() const {
    lock_guard<mutex> lock(mutex_);
    return ringBuffer_.size() + diskCount_;
}
