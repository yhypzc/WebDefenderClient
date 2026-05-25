#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <queue>
#include <string>
#include <thread>

class CacheDatabaseManager;
class UrlCheckResultQueue;

class UrlCheckClient {
public:
    UrlCheckClient(std::string host,
                   uint16_t port,
                   std::string path,
                   UrlCheckResultQueue& result_queue,
                   CacheDatabaseManager& database);
    ~UrlCheckClient();

    UrlCheckClient(const UrlCheckClient&) = delete;
    UrlCheckClient& operator=(const UrlCheckClient&) = delete;

    const std::string& host() const;
    uint16_t port() const;
    bool isSelfUrl(const std::string& url) const;
    void start();
    void requestStop();
    void stop();
    void submit(std::string url, std::string conn_key);
    bool checkUrl(const std::string& url, std::string& response_out) const;

private:
    struct UrlTask {
        std::string url;
        std::string conn_key;
    };

    static std::string jsonEscape(const std::string& value);
    void workerLoop();

    std::string host_;
    uint16_t port_;
    std::string path_;
    UrlCheckResultQueue& result_queue_;
    CacheDatabaseManager& database_;
    std::queue<UrlTask> queue_;
    mutable std::mutex mutex_;
    std::condition_variable cv_;
    std::atomic<bool> running_{false};
    std::thread worker_;
};
