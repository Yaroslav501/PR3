// src/main.cpp
#include <iostream>
#include <csignal>
#include <thread>
#include <filesystem>
#include "../include/ConfigManager.hpp"
#include "../include/LogCollector.hpp"
#include "../include/Sender.hpp"

using namespace std;
namespace fs = std::filesystem;

volatile bool running = true;

void signalHandler(int /*sig*/) {
    cout << "\n[SIEM Agent] Received signal, shutting down...\n";
    running = false;
}

int main() {
    signal(SIGINT, signalHandler);
    signal(SIGTERM, signalHandler);

    try {
        ConfigManager config("config.json");
        Sender sender(config.getSenderConfig());

        auto eventHandler = [&](const SecurityEvent& ev) {
            sender.addEvent(ev);
        };

        LogCollector collector(
            "localhost",
            eventHandler,
            config.getSources(),
            config.getFilterConfig()
        );
        collector.startMonitoring();

        cout << "[SIEM Agent] Started. Sending events every "
             << config.getSendInterval() << " seconds.\n";

        while (running) {
            sender.sendBatch();
            this_thread::sleep_for(chrono::seconds(config.getSendInterval()));
        }

        collector.stop();
        sender.sendBatch();

        cout << "[SIEM Agent] Shutdown complete.\n";
        return 0;

    } catch (const exception& e) {
        cerr << "[SIEM Agent] Fatal error: " << e.what() << "\n";
        return 1;
    }
}
