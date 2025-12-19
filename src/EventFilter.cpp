// src/EventFilter.cpp
#include "../include/EventFilter.hpp"
#include <algorithm>

EventFilter::EventFilter(const EventFilter::Config& config) : config_(config) {}

int EventFilter::severityToInt(const string& severity) const {
    if (severity == "low") return 0;
    if (severity == "medium") return 1;
    if (severity == "high" || severity == "critical") return 2;
    return 0;
}

bool EventFilter::shouldForward(const SecurityEvent& event) const {
    // Исключаем по типу события
    if (config_.excludeEventTypes.count(event.event_type) > 0) {
        return false;
    }

    // Исключаем по процессу
    if (config_.excludeProcesses.count(event.process) > 0) {
        return false;
    }

    // Проверяем минимальную серьёзность
    if (severityToInt(event.severity) < severityToInt(config_.minSeverity)) {
        return false;
    }

    return true;
}
