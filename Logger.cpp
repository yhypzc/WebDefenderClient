#include "Logger.h"

#include <chrono>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <sstream>

namespace {
std::mutex g_log_mutex;

std::string current_time_string() {
    auto now = std::chrono::system_clock::now();
    std::time_t now_time = std::chrono::system_clock::to_time_t(now);
    std::tm local_time{};
    localtime_r(&now_time, &local_time);

    std::ostringstream oss;
    oss << std::put_time(&local_time, "%Y-%m-%d %H:%M:%S");
    return oss.str();
}

void write_log(std::string log_level, std::ostream& out, const std::string& message) {
    std::lock_guard<std::mutex> lock(g_log_mutex);
    out << log_level << " [" << current_time_string() << "] " << message << std::endl;
}
} // namespace

void log_info(const std::string& message) {
    write_log("[+]",std::cout, message);
}

void log_error(const std::string& message) {
    write_log("[-]",std::cerr, message);
}
