// src/LogCollector.cpp
#include "../include/LogCollector.hpp"
#include <sys/inotify.h>
#include <unistd.h>
#include <poll.h>
#include <pwd.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include "../include/parsers/AuditdLogParser.hpp"
#include "../include/parsers/SyslogParser.hpp"
#include "../include/parsers/BashHistoryParser.hpp"

using namespace std;
namespace fs = std::filesystem;

// Инициализация компонентов сбора логов
LogCollector::LogCollector(
    const string& hostname,
    const EventCallback& callback,
    const ConfigManager::Sources& sources,
    const EventFilter::Config& filterConfig
) : hostname_(hostname),
    callback_(callback),
    tracker_("agent_state.json"),
    sources_(sources),
    filter_(filterConfig) {
    
    // Инициализация inotify в неблокирующем режиме
    inotifyFd_ = inotify_init1(IN_NONBLOCK);
    if (inotifyFd_ == -1) {
        perror("inotify_init1");
        throw runtime_error("Failed to initialize inotify");
    }
}

LogCollector::~LogCollector() {
    stop();
    if (inotifyFd_ >= 0) close(inotifyFd_);
}

// Запуск наблюдения за файлами в зависимости от конфигурации
void LogCollector::startMonitoring() {
    if (sources_.auditd) addAuditdSource();
    if (sources_.syslog) addSyslogSource();
    if (sources_.auth) addAuthLogSource();
    if (sources_.bash_history) addBashHistorySources();

    running_ = true;
    monitorThread_ = thread(&LogCollector::monitorLoop, this); // Запуск фонового потока
}

// Остановка фонового потока
void LogCollector::stop() {
    running_ = false;
    if (monitorThread_.joinable()) monitorThread_.join();
}

// Добавление audit.log в список отслеживаемых файлов
void LogCollector::addAuditdSource() {
    fs::path p("/var/log/audit/audit.log");
    if (fs::exists(p)) {
        watchedPaths_.push_back(p);
        registerWatch(p);
    }
}

// Добавление syslog
void LogCollector::addSyslogSource() {
    fs::path p("/var/log/syslog");
    if (fs::exists(p)) {
        watchedPaths_.push_back(p);
        registerWatch(p);
    }
}

// Добавление auth.log
void LogCollector::addAuthLogSource() {
    fs::path p("/var/log/auth.log");
    if (fs::exists(p)) {
        watchedPaths_.push_back(p);
        registerWatch(p);
    }
}

// Добавление bash_history
void LogCollector::addBashHistorySources() {
    vector<fs::path> homeDirs = {"/root"};
    if (fs::exists("/home")) {
        for (const auto& entry : fs::directory_iterator("/home")) {
            if (entry.is_directory()) {
                homeDirs.push_back(entry.path());
            }
        }
    }
    for (const auto& home : homeDirs) {
        fs::path bashHist = home / ".bash_history";
        if (fs::exists(bashHist)) {
            watchedPaths_.push_back(bashHist);
            registerWatch(bashHist);
        }
    }
}

// Регистрация наблюдения за конкретным файлом
void LogCollector::registerWatch(const fs::path& path) {
    int wd = inotify_add_watch(inotifyFd_, path.c_str(),
        IN_MODIFY | IN_MOVE_SELF | IN_CREATE | IN_DELETE_SELF);
    if (wd == -1) {
        cerr << "[WARN] Failed to watch " << path << "\n";
    } else {
        cout << "[INFO] Watching " << path << "\n";
    }
}

// Основной цикл фонового потока
void LogCollector::monitorLoop() {
    vector<char> buffer(4096);
    pollfd pfd = {inotifyFd_, POLLIN, 0};

    while (running_) {
        if (poll(&pfd, 1, 1000) <= 0) continue;

        ssize_t len = read(inotifyFd_, buffer.data(), buffer.size());
        if (len <= 0) continue;

        size_t i = 0;
        while (i < static_cast<size_t>(len)) {
            inotify_event* event = reinterpret_cast<inotify_event*>(&buffer[i]);
            handleInotifyEvent(event);  // Обработка одного события
            i += sizeof(inotify_event) + event->len;
        }
    }
}

// Обрабатываем первый файл из списка
void LogCollector::handleInotifyEvent(const inotify_event* event) {
    if (event->mask & IN_MODIFY) {
        for (const auto& path : watchedPaths_) {
            string filename = path.filename();
            string sourceType, username = "unknown";

            // Определяем тип источника по имени файла
            if (filename == "audit.log") {
                sourceType = "auditd";
            } else if (filename == "syslog") {
                sourceType = "syslog";
            } else if (filename == "auth.log") {
                sourceType = "auth";
            } else if (filename == ".bash_history") {
                sourceType = "bash_history";
                username = path.parent_path().filename();
            } else {
                continue;
            }

            processFile(path, sourceType, username);
            inotify_rm_watch(inotifyFd_, event->wd);
            registerWatch(path);
            break;
        }
    }

    // Обработка ротации логов
    if (event->mask & (IN_MOVE_SELF | IN_DELETE_SELF)) {
        for (const auto& path : watchedPaths_) {
            if (path.filename() == event->name) {
                // Ждём появления нового файла
                for (int i = 0; i < 20 && !fs::exists(path); ++i) {
                    this_thread::sleep_for(chrono::milliseconds(100));
                }
                if (fs::exists(path)) {
                    registerWatch(path);
                }
                break;
            }
        }
    }
}

// Чтение новых строк из файла/отправка распарсенных событий
void LogCollector::processFile(const fs::path& path, const string& sourceType, const string& username) {
    off_t lastPos = tracker_.getPosition(path.string()); // Позиция последнего прочтения
    ifstream file(path, ios::binary);
    if (!file.is_open()) return;

    file.seekg(lastPos); // Читаем только новые данные
    string content(
        (istreambuf_iterator<char>(file)),
        istreambuf_iterator<char>()
    );
    file.close();

    if (content.empty()) return;

    istringstream iss(content);
    string line;
    while (getline(iss, line)) {
        if (line.empty()) continue;

        optional<SecurityEvent> ev = nullopt;
        // Вызываем соответствующий парсер по типу источника
        if (sourceType == "auditd") {
            ev = AuditdLogParser::parse(line, hostname_);
        } else if (sourceType == "syslog" || sourceType == "auth") {
            ev = SyslogParser::parse(line, hostname_, sourceType);
        } else if (sourceType == "bash_history") {
            ev = BashHistoryParser::parseLine(line, hostname_, username, path);
        }

        // Если событие распарсилось и прошло фильтрацию — отправляем
        if (ev && filter_.shouldForward(*ev)) {
            callback_(*ev);
        }
    }

    // Обновляем позицию чтения и сохраняем в файл
    tracker_.setPosition(path.string(), lastPos + content.size());
    tracker_.save();
}
