// src/parsers/BashHistoryParser.cpp
#include "../../include/parsers/BashHistoryParser.hpp"
#include <filesystem>
#include <sstream>
#include <iomanip>
#include <ctime>

using namespace std;
namespace fs = filesystem;

// Преобразуем время
string timeToISO8601(time_t t) {
    struct tm tm_info;
    gmtime_r(&t, &tm_info);
    ostringstream oss;
    oss << put_time(&tm_info, "%FT%T") << 'Z';
    return oss.str();
}

// Определяем уровень серьёзности события
string getSeverityByCommand(const string& cmd) {
    if (cmd.empty()) return "low";

    string c = cmd;
    transform(c.begin(), c.end(), c.begin(), ::tolower);

    // Опасные команды
    if (c.find("rm ") != string::npos ||
        c.find("dd ") != string::npos ||
        c.find("mkfs") != string::npos ||
        c.find("chmod") != string::npos ||
        c.find("chown") != string::npos ||
        c.find("passwd") != string::npos ||
        c.find("useradd") != string::npos ||
        c.find("userdel") != string::npos ||
        c.find("iptables") != string::npos ||
        c.find("ufw") != string::npos) {
        return "high";
    }

    // Подозрительные команды
    if (c.find("sudo") != string::npos ||
        c.find("su ") != string::npos ||
        c.find("scp ") != string::npos ||
        c.find("wget ") != string::npos ||
        c.find("curl ") != string::npos) {
        return "medium";
    }

    return "low";
}

// Парсим строку в структурированное событие
optional<SecurityEvent> BashHistoryParser::parseLine(
    const string& line,
    const string& hostname,
    const string& username,
    const filesystem::path& file_path
) {
    if (line.empty()) return nullopt;

    // Используем время последнего изменения файла
    try {
        auto last_write = fs::last_write_time(file_path); // Время записи файла
        // Преобразуем в секунды с эпохи Unix
        auto sctp = last_write.time_since_epoch();
        auto ts = chrono::duration_cast<chrono::seconds>(sctp).count();
        string timestamp = timeToISO8601(static_cast<time_t>(ts));

        // Формируем событие
        SecurityEvent ev;
        ev.timestamp = timestamp;
        ev.hostname = hostname;
        ev.source = "bash_history";
        ev.event_type = "command_executed";
        ev.severity = getSeverityByCommand(line);
        ev.user = username;
        ev.process = "bash";
        ev.command = line;
        ev.raw_log = line;

        return ev;
    } catch (const fs::filesystem_error&) {
        // Если не удалось получить время модификации — используем текущее время
        string timestamp = timeToISO8601(time(nullptr));
        SecurityEvent ev;
        ev.timestamp = timestamp;
        ev.hostname = hostname;
        ev.source = "bash_history";
        ev.event_type = "command_executed";
        ev.severity = getSeverityByCommand(line);
        ev.user = username;
        ev.process = "bash";
        ev.command = line;
        ev.raw_log = line;
        return ev;
    }
}
