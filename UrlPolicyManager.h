#pragma once

#include "CacheDatabaseManager.h"
#include "UrlCheckResult.h"

#include <atomic>
#include <thread>

class UrlPolicyManager {
public:
    UrlPolicyManager(UrlCheckResultQueue& result_queue,
                     CacheDatabaseManager& database,
                     bool block_warn,
                     int retention_days);
    ~UrlPolicyManager();

    UrlPolicyManager(const UrlPolicyManager&) = delete;
    UrlPolicyManager& operator=(const UrlPolicyManager&) = delete;

    void start();
    void stop();

private:
    void workerLoop();
    void handleResult(const UrlCheckResult& result);

    UrlCheckResultQueue& result_queue_;
    CacheDatabaseManager& database_;
    bool block_warn_;
    int retention_days_;
    std::atomic<bool> running_{false};
    std::thread worker_;
};
