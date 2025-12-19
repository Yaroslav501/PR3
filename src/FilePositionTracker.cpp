// src/FilePositionTracker.cpp
#include "../include/FilePositionTracker.hpp"
#include <fstream>
#include <filesystem>
#include <iostream>

using namespace std;
namespace fs = filesystem;

// Загружаем состояние из файла при создании объекта
FilePositionTracker::FilePositionTracker(const fs::path& stateFile)
    : stateFile_(stateFile) {
    load();
}

FilePositionTracker::~FilePositionTracker() {
    save();
}

// Возвращаем сохранённую позицию чтения для заданного файла
off_t FilePositionTracker::getPosition(const string& path) const {
    auto it = positions_.find(path);
    return (it != positions_.end()) ? it->second : 0;
}

// Обновляем или добавляет позицию чтения для указанного файла
void FilePositionTracker::setPosition(const string& path, off_t pos) {
    positions_[path] = pos;
}

// Сохраняем все позиции в формате JSON
void FilePositionTracker::save() {
    json j;
    for (const auto& [path, pos] : positions_) {
        j["positions"][path] = pos;
    }

    ofstream ofs(stateFile_);
    if (!ofs.is_open()) {
        cerr << "[ERROR] Cannot open state file for writing: " << stateFile_ << "\n";
        return;
    }

    ofs << j.dump(2);
    cout << "[DEBUG] Saved state to " << stateFile_ << ": " << j.dump(2) << "\n";
}

// Загружаем позиции из файла при старте агента
void FilePositionTracker::load() {
    // Если файл состояния не существует
    if (!fs::exists(stateFile_)) {
        cout << "[INFO] State file not found: " << stateFile_ << "\n";
        return;
    }

    ifstream ifs(stateFile_);
    if (!ifs.is_open()) {
        cerr << "[ERROR] Cannot open state file for reading: " << stateFile_ << "\n";
        return;
    }

    json j;
    try {
        ifs >> j;
        cout << "[DEBUG] Loaded state from " << stateFile_ << ": " << j.dump(2) << "\n";

        // Проверяем корректность структуры JSON
        if (j.contains("positions") && j["positions"].is_object()) {
            for (auto& [path, pos] : j["positions"].items()) {
                positions_[path] = pos.get<off_t>();
            }
        } else {
            cout << "[WARN] No 'positions' field found in state file.\n";
        }
    } catch (const exception& e) {
        // При ошибке парсинга — сбрасываем состояние
        cerr << "[ERROR] Failed to parse state file: " << e.what() << "\n";
        positions_.clear();
    }
}
