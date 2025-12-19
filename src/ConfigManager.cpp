// src/ConfigManager.cpp
#include "../include/ConfigManager.hpp"
#include <fstream>
#include <iostream>

// Загружаем конфигурацию из json-файла
void ConfigManager::loadConfig(const fs::path& path) {
    // Проверяем, существует ли файл конфигурации
    if (!std::filesystem::exists(path)) {
        throw std::runtime_error("Config file not found: " + path.string());
    }

    // Пытаемся открыть файл для чтения
    std::ifstream f(path);
    if (!f.is_open()) {
        throw std::runtime_error("Cannot open config file: " + path.string());
    }

    json config;
    f >> config;

    // Настройки подключения к серверу
    if (config.contains("server") && config["server"].is_object()) {
        auto& s = config["server"];
        if (s.contains("host") && s["host"].is_string()) senderConfig_.host = s["host"];
        if (s.contains("port") && s["port"].is_number_integer()) senderConfig_.port = s["port"];
    }

    // Настройки логгирования
    if (config.contains("logging") && config["logging"].is_object()) {
        auto& l = config["logging"];
        // Загружаем уникальный ID агента
        if (l.contains("agent_id") && l["agent_id"].is_string()) {
            senderConfig_.agentId = l["agent_id"];
        }
        // Интервал отправки событий
        if (l.contains("send_interval") && l["send_interval"].is_number_integer()) {
            sendInterval_ = l["send_interval"];
        }
        // Максимальное количество событий в одном пакете
        if (l.contains("batch_size") && l["batch_size"].is_number_integer()) {
            batchSize_ = static_cast<size_t>(l["batch_size"]);
        }
        // Включаем нужные источники логов из массива
        if (l.contains("sources") && l["sources"].is_array()) {
            for (const auto& src : l["sources"]) {
                if (src == "auditd") sources_.auditd = true;
                else if (src == "syslog") sources_.syslog = true;
                else if (src == "auth") sources_.auth = true;
                else if (src == "bash_history") sources_.bash_history = true;
            }
        }
    }

    // Правила фильтрации событий
    if (config.contains("filtering") && config["filtering"].is_object()) {
        auto& f = config["filtering"];
        // Список типов событий, которые нужно игнорировать
        if (f.contains("exclude_event_types") && f["exclude_event_types"].is_array()) {
            for (const auto& et : f["exclude_event_types"]) {
                if (et.is_string()) filterConfig_.excludeEventTypes.insert(et);
            }
        }
        // Список процессов, события от которых игнорируются
        if (f.contains("exclude_processes") && f["exclude_processes"].is_array()) {
            for (const auto& proc : f["exclude_processes"]) {
                if (proc.is_string()) filterConfig_.excludeProcesses.insert(proc);
            }
        }
        // Минимальный уровень серьёзности для отправки
        if (f.contains("min_severity") && f["min_severity"].is_string()) {
            filterConfig_.minSeverity = f["min_severity"];
        }
    }
}

// Загружает конфигурацию при создании объекта
ConfigManager::ConfigManager(const fs::path& configPath) {
    loadConfig(configPath);
}
