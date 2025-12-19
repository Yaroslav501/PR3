// src/parsers/AuditdLogParser.cpp
#include "../../include/parsers/AuditdLogParser.hpp"
#include <regex>
#include <sstream>
#include <iomanip>
#include <ctime>

using namespace std;

string unixTimestampToISO8601(double unix_ts) {
    time_t sec = static_cast<time_t>(unix_ts);
    int microsec = static_cast<int>((unix_ts - static_cast<double>(sec)) * 1000000);
    struct tm tm_info;
    gmtime_r(&sec, &tm_info);
    ostringstream oss;
    oss << put_time(&tm_info, "%FT%T");
    if (microsec > 0) {
        oss << '.' << setfill('0') << setw(6) << microsec;
    }
    oss << 'Z';
    return oss.str();
}

// Определяем уровень серьёзности по типу события auditd
string getSeverityByEventType(const string& event_type) {
    if (event_type == "USER_LOGIN" ||
        event_type == "USER_AUTH" ||
        event_type == "USER_ACCT" ||
        event_type == "USER_START" ||
        event_type == "USER_CMD" ||
        event_type == "CRED_ACQ" ||
        event_type == "CRED_DISP") {
        return "medium";
    }
    if (event_type == "ANOM_ABEND" ||
        event_type == "ANOM_ACCESS_FS" ||
        event_type == "ANOM_EXEC" ||
        event_type == "ANOM_MK_EXEC") {
        return "high";
    }
    return "low";
}

// Парсит одну строку auditd-лога в структурированное событие
optional<SecurityEvent> AuditdLogParser::parse(const string& line, const string& hostname) {
    if (line.empty() || line[0] != 't') return nullopt;

    // Извлекаем тип события
    regex typeRegex(R"regex(type=([A-Z_]+))regex");
    smatch typeMatch;
    if (!regex_search(line, typeMatch, typeRegex)) return nullopt;
    string event_type = typeMatch[1].str();

    // Извлекаем временную метку
    regex auditRegex(R"regex(msg=audit\((\d+\.\d+):\d+\))regex");
    smatch auditMatch;
    if (!regex_search(line, auditMatch, auditRegex)) return nullopt;
    double unix_ts = stod(auditMatch[1].str());
    string timestamp = unixTimestampToISO8601(unix_ts);

    // Извлекаем пользователя
    string user = "unknown";
    regex auidRegex(R"regex(auid=(\d+))regex");
    smatch auidMatch;
    if (regex_search(line, auidMatch, auidRegex)) {
        user = auidMatch[1].str();
    } else {
        regex uidRegex(R"regex(uid=(\d+))regex");
        smatch uidMatch;
        if (regex_search(line, uidMatch, uidRegex)) {
            user = uidMatch[1].str();
        }
    }

    // Извлекаем процесс
    string process = "unknown";
    regex exeRegex1(R"regex(exe="([^"]+)")regex");
    smatch exeMatch1;
    if (regex_search(line, exeMatch1, exeRegex1)) {
        process = exeMatch1[1].str();
    } else {
        regex exeRegex2(R"regex(msg='[^']*exe="([^"]+)"[^']*')regex");
        smatch exeMatch2;
        if (regex_search(line, exeMatch2, exeRegex2)) {
            process = exeMatch2[1].str();
        }
    }

    // Формируем событие
    SecurityEvent ev;
    ev.timestamp = timestamp;
    ev.hostname = hostname;
    ev.source = "auditd";
    ev.event_type = event_type;
    ev.severity = getSeverityByEventType(event_type);
    ev.user = user;
    ev.process = process;
    ev.command = "";
    ev.raw_log = line;

    return ev;
}
