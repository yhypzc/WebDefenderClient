#pragma once

#include "UrlCheckResult.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

struct DomainPolicy {
    std::string domain;
    std::string action;
    std::string verdict;
    int confidence = 0;
    std::string reason;
    int64_t updated_at = 0;
    int64_t inserted_at = 0;
    int64_t expires_at = 0;
};

struct sqlite3;

class CacheDatabaseManager {
public:
    explicit CacheDatabaseManager(std::string database_path = "./database/url_database.db",
                                  int retention_days = 30);
    ~CacheDatabaseManager();

    CacheDatabaseManager(const CacheDatabaseManager&) = delete;
    CacheDatabaseManager& operator=(const CacheDatabaseManager&) = delete;

    bool init();
    void start();
    void stop();

    bool hasValidUrlCache(const std::string& url, const std::string& domain);
    bool saveUrlCache(const UrlCheckResult& result, int retention_days);
    bool upsertDomainPolicy(const DomainPolicy& policy);
    bool findDomainPolicy(const std::string& domain, DomainPolicy& policy);
    bool isDomainBlocked(const std::string& domain, DomainPolicy* policy_out = nullptr);
    std::vector<std::string> listBlockedDomains();
    void setPolicyChangedCallback(std::function<void()> callback);
    void refreshSelfWhitelist(const std::string& server_host);
    void cleanupExpired();

private:
    bool execSql(const std::string& sql);
    bool ensureSchema();
    void maintenanceLoop();

    std::string database_path_;
    int retention_days_;
    sqlite3* db_ = nullptr;
    std::mutex mutex_;
    std::mutex callback_mutex_;
    std::function<void()> policy_changed_callback_;
    std::atomic<bool> running_{false};
    std::thread worker_;
};
