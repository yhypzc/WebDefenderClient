#include "UrlPolicyManager.h"

#include "Logger.h"
#include "UrlUtils.h"

#include <chrono>

namespace {

int64_t now_seconds() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

int64_t retention_expiry(int retention_days) {
    return now_seconds() + static_cast<int64_t>(retention_days) * 24 * 60 * 60;
}

} // namespace

UrlPolicyManager::UrlPolicyManager(UrlCheckResultQueue& result_queue,
                                   CacheDatabaseManager& database,
                                   bool block_warn,
                                   int retention_days)
    : result_queue_(result_queue),
      database_(database),
      block_warn_(block_warn),
      retention_days_(retention_days) {}

UrlPolicyManager::~UrlPolicyManager() {
    stop();
}

void UrlPolicyManager::start() {
    bool expected = false;
    if (!running_.compare_exchange_strong(expected, true)) {
        return;
    }
    worker_ = std::thread(&UrlPolicyManager::workerLoop, this);
}

void UrlPolicyManager::stop() {
    bool expected = true;
    if (!running_.compare_exchange_strong(expected, false)) {
        return;
    }
    result_queue_.set_done();
    if (worker_.joinable()) {
        worker_.join();
    }
}

void UrlPolicyManager::workerLoop() {
    log_info("[Policy] UrlPolicyManager started");
    UrlCheckResult result;
    while (running_ && result_queue_.pop(result)) {
        handleResult(result);
    }
    log_info("[Policy] UrlPolicyManager stopped");
}

void UrlPolicyManager::handleResult(const UrlCheckResult& result) {
    if (!result.success) {
        log_info("[Policy] URL check failed, allow without cache: " + result.request_url + " error: " + result.error);
        return;
    }

    std::string domain = normalize_domain(result.domain);
    if (domain.empty() || is_ip_address(domain)) {
        return;
    }

    if (result.verdict == "safe") {
        database_.saveUrlCache(result, retention_days_);
        return;
    }

    if (result.verdict == "warn") {
        database_.saveUrlCache(result, retention_days_);
        log_info("[Policy] Warn verdict, allowed by default: " + domain + " reason: " + result.reason);
        if (!block_warn_) {
            return;
        }

        DomainPolicy policy;
        policy.domain = domain;
        policy.action = "block";
        policy.verdict = "warn";
        policy.confidence = result.confidence;
        policy.reason = result.reason.empty() ? "warn verdict escalated by config" : result.reason;
        policy.updated_at = now_seconds();
        policy.inserted_at = policy.updated_at;
        policy.expires_at = retention_expiry(retention_days_);
        database_.upsertDomainPolicy(policy);
        log_info("[Policy] Warn verdict escalated to block: " + domain);
        return;
    }

    if (result.verdict == "block") {
        database_.saveUrlCache(result, retention_days_);

        DomainPolicy policy;
        policy.domain = domain;
        policy.action = "block";
        policy.verdict = "block";
        policy.confidence = result.confidence;
        policy.reason = result.reason.empty() ? "block verdict from server" : result.reason;
        policy.updated_at = now_seconds();
        policy.inserted_at = policy.updated_at;
        policy.expires_at = retention_expiry(retention_days_);
        database_.upsertDomainPolicy(policy);
        log_info("[Policy] Block policy enabled for domain: " + domain + " reason: " + policy.reason);
        return;
    }

    log_info("[Policy] Unknown verdict, consumed without action: " + result.verdict + " url: " + result.request_url);
}
