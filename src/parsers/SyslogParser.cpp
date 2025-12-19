// src/parsers/SyslogParser.cpp
#include "../../include/parsers/SyslogParser.hpp"
#include <regex>
#include <sstream>
#include <iomanip>
#include <ctime>

using namespace std;

// Преобразуем время
string syslogTimestampToISO8601(const string& datePart) {
    // Парсим: "Jan 15 10:30:00"
    istringstream iss(datePart);
    string monthStr, dayStr, timeStr;
    iss >> monthStr >> dayStr >> timeStr;

    if (monthStr.empty() || dayStr.empty() || timeStr.empty()) {
        return "1970-01-01T00:00:00Z"; // fallback
    }

    // Карта месяцев
    static const unordered_map<string, int> monthMap = {
        {"Jan", 0}, {"Feb", 1}, {"Mar", 2}, {"Apr", 3},
        {"May", 4}, {"Jun", 5}, {"Jul", 6}, {"Aug", 7},
        {"Sep", 8}, {"Oct", 9}, {"Nov", 10}, {"Dec", 11}
    };

    int month = 0;
    if (monthMap.count(monthStr)) {
        month = monthMap.at(monthStr);
    }

    int day = stoi(dayStr);
    int hour = stoi(timeStr.substr(0, 2));
    int min = stoi(timeStr.substr(3, 2));
    int sec = stoi(timeStr.substr(6, 2));

    // Используем текущий год
    time_t now = time(nullptr);
    struct tm tm_now;
    gmtime_r(&now, &tm_now);
    int year = tm_now.tm_year + 1900;

    // Собираем структуру времени
    struct tm tm_event = {};
    tm_event.tm_year = year - 1900;
    tm_event.tm_mon = month;
    tm_event.tm_mday = day;
    tm_event.tm_hour = hour;
    tm_event.tm_min = min;
    tm_event.tm_sec = sec;
    tm_event.tm_isdst = -1;

    // Преобразуем
    time_t utc_time = timegm(&tm_event);
    if (utc_time == -1) {
        utc_time = mktime(&tm_event);
    }

    gmtime_r(&utc_time, &tm_event);
    ostringstream oss;
    oss << put_time(&tm_event, "%FT%T") << 'Z';
    return oss.str();
}

// Определяет event_type и severity по сообщению и программе
pair<string, string> getEventTypeAndSeverity(const string& prog, const string& msg) {
    string event_type = "unknown";
    string severity = "low";

    // Приведём к нижнему регистру
    string p = prog, m = msg;
    transform(p.begin(), p.end(), p.begin(), ::tolower);
    transform(m.begin(), m.end(), m.begin(), ::tolower);

    if (p == "sshd") {
        if (m.find("accepted") != string::npos) {
            event_type = "user_login";
            severity = "medium";
        } else if (m.find("failed") != string::npos || m.find("invalid") != string::npos) {
            event_type = "user_login_failed";
            severity = "high";
        } else if (m.find("session opened") != string::npos) {
            event_type = "session_opened";
            severity = "medium";
        } else if (m.find("session closed") != string::npos) {
            event_type = "session_closed";
            severity = "low";
        }
    } else if (p == "sudo") {
        event_type = "privilege_escalation";
        severity = "medium";
        if (m.find("failed") != string::npos) {
            event_type = "privilege_escalation_failed";
            severity = "high";
        }
    } else if (p == "systemd") {
        if (m.find("started") != string::npos) {
            event_type = "service_started";
            severity = "low";
        } else if (m.find("failed") != string::npos) {
            event_type = "service_failed";
            severity = "high";
        }
    } else {
        if (m.find("error") != string::npos || m.find("fail") != string::npos) {
            severity = "high";
        } else if (m.find("warning") != string::npos) {
            severity = "medium";
        }
        event_type = p + "_event";
    }

    return {event_type, severity};
}

// Извлекаем имя пользователя из сообщения
string extractUser(const string& msg) {
    static const vector<regex> patterns = {
        regex(R"(for\s+([a-zA-Z0-9._-]+))"),
        regex(R"(USER=([a-zA-Z0-9._-]+))"),
        regex(R"(user\s*=\s*([a-zA-Z0-9._-]+))"),
        regex(R"(^([a-zA-Z0-9._-]+)\s*:)")
    };

    for (const auto& re : patterns) {
        smatch match;
        if (regex_search(msg, match, re) && match.size() > 1) {
            return match[1].str();
        }
    }
    return "unknown";
}

// Извлекаем команду
string extractCommand(const string& prog, const string& msg) {
    if (prog == "sudo") {
        regex cmdRe(R"(COMMAND=([^\s]+))");
        smatch match;
        if (regex_search(msg, match, cmdRe)) {
            return match[1].str();
        }
    }
    return "";
}

optional<SecurityEvent> SyslogParser::parse(const string& line, const string& hostname, const string& source) {
    if (line.empty()) return nullopt;

    // Основное регулярное выражение для syslog
    regex syslogRe(R"(^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([a-zA-Z0-9._-]+)(?:\[\d+\])?:\s+(.+)$)");
    smatch match;

    if (!regex_match(line, match, syslogRe)) {
        return nullopt;
    }

    string datePart = match[1].str();
    string hostFromLog = match[2].str();
    string program = match[3].str();
    string message = match[4].str();

    string timestamp = syslogTimestampToISO8601(datePart);
    auto [event_type, severity] = getEventTypeAndSeverity(program, message);
    string user = extractUser(message);
    string command = extractCommand(program, message);

    SecurityEvent ev;
    ev.timestamp = timestamp;
    ev.hostname = hostname;
    ev.source = source;
    ev.event_type = event_type;
    ev.severity = severity;
    ev.user = user;
    ev.process = program;
    ev.command = command;
    ev.raw_log = line;

    return ev;
}
