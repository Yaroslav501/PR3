// src/common.cpp
#include "../include/common.hpp"
#include <cctype>

using namespace std;

string sanitizeString(const string& input) {
    string result;
    result.reserve(input.size());
    for (char c : input) {
        if (static_cast<unsigned char>(c) < 0x20 && c != '\t' && c != '\n' && c != '\r') {
            // Пропускаем управляющие символы, включая \0
            continue;
        }
        result += c;
    }
    return result;
}

json SecurityEvent::toJSON() const {
    return json{
        {"timestamp", timestamp},
        {"hostname", hostname},
        {"source", source},
        {"event_type", event_type},
        {"severity", severity},
        {"user", user},
        {"process", process},
        {"command", command},
        {"raw_log", sanitizeString(raw_log)}  // ← безопасная строка
    };
}
