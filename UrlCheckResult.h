#pragma once

#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <optional>
#include <queue>
#include <string>

struct UrlCheckResult {
    std::string request_url;
    std::string response_url;
    std::string domain;
    std::string verdict;
    int confidence = 0;
    int score = 0;
    std::string reason;
    std::string source = "server";
    std::string expires_at_text;
    int64_t checked_at = 0;
    int64_t expires_at = 0;
    bool success = false;
    std::string error;
};

class UrlCheckResultQueue {
public:
    void push(UrlCheckResult result);
    bool pop(UrlCheckResult& result);
    void set_done();

private:
    std::queue<UrlCheckResult> queue_;
    std::mutex mutex_;
    std::condition_variable cv_;
    bool done_ = false;
};

std::optional<UrlCheckResult> parse_url_check_response(const std::string& request_url,
                                                       const std::string& response_body);
