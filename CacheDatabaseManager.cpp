#include "CacheDatabaseManager.h"

#include "Logger.h"
#include "UrlUtils.h"

#include <chrono>
#include <dlfcn.h>
#include <filesystem>
#include <functional>
#include <thread>
#include <utility>

struct sqlite3_stmt;

namespace {

constexpr int SQLITE_OK = 0;
constexpr int SQLITE_ROW = 100;
constexpr int SQLITE_DONE = 101;

struct SQLiteApi {
    void* handle = nullptr;
    int (*open)(const char*, sqlite3**) = nullptr;
    int (*close)(sqlite3*) = nullptr;
    const char* (*errmsg)(sqlite3*) = nullptr;
    int (*exec)(sqlite3*, const char*, int (*)(void*, int, char**, char**), void*, char**) = nullptr;
    void (*free_fn)(void*) = nullptr;
    int (*prepare_v2)(sqlite3*, const char*, int, sqlite3_stmt**, const char**) = nullptr;
    int (*bind_text)(sqlite3_stmt*, int, const char*, int, void (*)(void*)) = nullptr;
    int (*bind_int)(sqlite3_stmt*, int, int) = nullptr;
    int (*bind_int64)(sqlite3_stmt*, int, long long) = nullptr;
    int (*step)(sqlite3_stmt*) = nullptr;
    int (*finalize)(sqlite3_stmt*) = nullptr;
    const unsigned char* (*column_text)(sqlite3_stmt*, int) = nullptr;
    int (*column_int)(sqlite3_stmt*, int) = nullptr;
    long long (*column_int64)(sqlite3_stmt*, int) = nullptr;

    template <typename T>
    bool loadSymbol(const char* name, T& target) {
        target = reinterpret_cast<T>(dlsym(handle, name));
        return target != nullptr;
    }

    bool load() {
        if (handle != nullptr) {
            return true;
        }

        const char* candidates[] = {"libsqlite.so", "libsqlite3.so"};
        for (const char* candidate : candidates) {
            handle = dlopen(candidate, RTLD_NOW);
            if (handle != nullptr) {
                break;
            }
        }

        if (handle == nullptr) {
            log_error(std::string("[CacheDB] Failed to load SQLite runtime: ") + dlerror());
            return false;
        }

        bool ok = loadSymbol("sqlite3_open", open) &&
                  loadSymbol("sqlite3_close", close) &&
                  loadSymbol("sqlite3_errmsg", errmsg) &&
                  loadSymbol("sqlite3_exec", exec) &&
                  loadSymbol("sqlite3_free", free_fn) &&
                  loadSymbol("sqlite3_prepare_v2", prepare_v2) &&
                  loadSymbol("sqlite3_bind_text", bind_text) &&
                  loadSymbol("sqlite3_bind_int", bind_int) &&
                  loadSymbol("sqlite3_bind_int64", bind_int64) &&
                  loadSymbol("sqlite3_step", step) &&
                  loadSymbol("sqlite3_finalize", finalize) &&
                  loadSymbol("sqlite3_column_text", column_text) &&
                  loadSymbol("sqlite3_column_int", column_int) &&
                  loadSymbol("sqlite3_column_int64", column_int64);
        if (!ok) {
            log_error("[CacheDB] Failed to load required SQLite symbols");
            dlclose(handle);
            handle = nullptr;
            return false;
        }else{
            log_info("[CacheDB] Successfully loaded required SQLite symbols");
        }

        return true;
    }
};

SQLiteApi g_sqlite;

int64_t now_seconds() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

int64_t days_to_seconds(int days) {
    return static_cast<int64_t>(days) * 24 * 60 * 60;
}

void bind_text(sqlite3_stmt* stmt, int index, const std::string& value) {
    g_sqlite.bind_text(stmt, index, value.c_str(), -1, nullptr);
}

} // namespace

CacheDatabaseManager::CacheDatabaseManager(std::string database_path, int retention_days)
    : database_path_(std::move(database_path)), retention_days_(retention_days) {}

CacheDatabaseManager::~CacheDatabaseManager() {
    stop();
    std::lock_guard<std::mutex> lock(mutex_);
    if (db_ != nullptr) {
        g_sqlite.close(db_);
        db_ = nullptr;
    }
}

bool CacheDatabaseManager::init() {
    std::lock_guard<std::mutex> lock(mutex_);

    if (!g_sqlite.load()) {
        return false;
    }

    std::filesystem::path db_path(database_path_);
    if (db_path.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(db_path.parent_path(), ec);
        if (ec) {
            log_error("[CacheDB] Failed to create database directory: " + ec.message());
            return false;
        }
    }

    if (g_sqlite.open(database_path_.c_str(), &db_) != SQLITE_OK) {
        log_error(std::string("[CacheDB] Failed to open database: ") + g_sqlite.errmsg(db_));
        return false;
    }

    if (!ensureSchema()) {
        return false;
    }

    log_info("[CacheDB] Opened database: " + database_path_);
    return true;
}

void CacheDatabaseManager::start() {
    bool expected = false;
    if (!running_.compare_exchange_strong(expected, true)) {
        return;
    }
    worker_ = std::thread(&CacheDatabaseManager::maintenanceLoop, this);
}

void CacheDatabaseManager::stop() {
    bool expected = true;
    if (!running_.compare_exchange_strong(expected, false)) {
        return;
    }
    if (worker_.joinable()) {
        worker_.join();
    }
}

bool CacheDatabaseManager::execSql(const std::string& sql) {
    char* err = nullptr;
    int rc = g_sqlite.exec(db_, sql.c_str(), nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        std::string message = err != nullptr ? err : "unknown";
        g_sqlite.free_fn(err);
        log_error("[CacheDB] SQL failed: " + message);
        return false;
    }
    return true;
}

bool CacheDatabaseManager::ensureSchema() {
    return execSql(
               "CREATE TABLE IF NOT EXISTS url_cache ("
               "id INTEGER PRIMARY KEY AUTOINCREMENT,"
               "url TEXT NOT NULL,"
               "domain TEXT NOT NULL,"
               "verdict TEXT NOT NULL,"
               "confidence INTEGER,"
               "reason TEXT,"
               "source TEXT,"
               "created_at INTEGER NOT NULL,"
               "inserted_at INTEGER NOT NULL,"
               "expires_at INTEGER"
               ");") &&
           execSql("CREATE INDEX IF NOT EXISTS idx_url_cache_domain ON url_cache(domain);") &&
           execSql("CREATE INDEX IF NOT EXISTS idx_url_cache_url ON url_cache(url);") &&
           execSql(
               "CREATE TABLE IF NOT EXISTS domain_policy ("
               "domain TEXT PRIMARY KEY,"
               "action TEXT NOT NULL,"
               "verdict TEXT,"
               "confidence INTEGER,"
               "reason TEXT,"
               "updated_at INTEGER NOT NULL,"
               "inserted_at INTEGER NOT NULL,"
               "expires_at INTEGER"
               ");") &&
           execSql("CREATE INDEX IF NOT EXISTS idx_domain_policy_action ON domain_policy(action);");
}

bool CacheDatabaseManager::hasValidUrlCache(const std::string& url, const std::string& domain) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (db_ == nullptr) {
        return false;
    }

    const char* sql =
        "SELECT 1 FROM url_cache "
        "WHERE (url = ? OR domain = ?) AND (expires_at IS NULL OR expires_at = 0 OR expires_at > ?) "
        "LIMIT 1;";
    sqlite3_stmt* stmt = nullptr;
    if (g_sqlite.prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        return false;
    }

    bind_text(stmt, 1, url);
    bind_text(stmt, 2, normalize_domain(domain));
    g_sqlite.bind_int64(stmt, 3, now_seconds());
    bool found = g_sqlite.step(stmt) == SQLITE_ROW;
    g_sqlite.finalize(stmt);
    return found;
}

bool CacheDatabaseManager::saveUrlCache(const UrlCheckResult& result, int retention_days) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (db_ == nullptr) {
        return false;
    }

    int64_t now = now_seconds();
    int64_t expires_at = result.expires_at > 0 ? result.expires_at : now + days_to_seconds(retention_days);
    const char* sql =
        "INSERT INTO url_cache(url, domain, verdict, confidence, reason, source, created_at, inserted_at, expires_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);";
    sqlite3_stmt* stmt = nullptr;
    if (g_sqlite.prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        log_error(std::string("[CacheDB] prepare saveUrlCache failed: ") + g_sqlite.errmsg(db_));
        return false;
    }

    bind_text(stmt, 1, result.response_url.empty() ? result.request_url : result.response_url);
    bind_text(stmt, 2, normalize_domain(result.domain));
    bind_text(stmt, 3, result.verdict);
    g_sqlite.bind_int(stmt, 4, result.confidence);
    bind_text(stmt, 5, result.reason);
    bind_text(stmt, 6, result.source);
    g_sqlite.bind_int64(stmt, 7, result.checked_at > 0 ? result.checked_at : now);
    g_sqlite.bind_int64(stmt, 8, now);
    g_sqlite.bind_int64(stmt, 9, expires_at);

    bool ok = g_sqlite.step(stmt) == SQLITE_DONE;
    if (!ok) {
        log_error(std::string("[CacheDB] saveUrlCache failed: ") + g_sqlite.errmsg(db_));
    }
    g_sqlite.finalize(stmt);
    return ok;
}

bool CacheDatabaseManager::upsertDomainPolicy(const DomainPolicy& policy) {
    bool ok = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (db_ == nullptr) {
            return false;
        }

        int64_t now = now_seconds();
        const char* sql =
            "INSERT OR REPLACE INTO domain_policy"
            "(domain, action, verdict, confidence, reason, updated_at, inserted_at, expires_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?);";
        sqlite3_stmt* stmt = nullptr;
        if (g_sqlite.prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
            log_error(std::string("[CacheDB] prepare upsertDomainPolicy failed: ") + g_sqlite.errmsg(db_));
            return false;
        }

        bind_text(stmt, 1, normalize_domain(policy.domain));
        bind_text(stmt, 2, policy.action);
        bind_text(stmt, 3, policy.verdict);
        g_sqlite.bind_int(stmt, 4, policy.confidence);
        bind_text(stmt, 5, policy.reason);
        g_sqlite.bind_int64(stmt, 6, policy.updated_at > 0 ? policy.updated_at : now);
        g_sqlite.bind_int64(stmt, 7, policy.inserted_at > 0 ? policy.inserted_at : now);
        g_sqlite.bind_int64(stmt, 8, policy.expires_at);

        ok = g_sqlite.step(stmt) == SQLITE_DONE;
        if (!ok) {
            log_error(std::string("[CacheDB] upsertDomainPolicy failed: ") + g_sqlite.errmsg(db_));
        }
        g_sqlite.finalize(stmt);
    }

    if (ok) {
        std::function<void()> callback;
        {
            std::lock_guard<std::mutex> callback_lock(callback_mutex_);
            callback = policy_changed_callback_;
        }
        if (callback) {
            callback();
        }
    }
    return ok;
}

bool CacheDatabaseManager::findDomainPolicy(const std::string& domain, DomainPolicy& policy) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (db_ == nullptr) {
        return false;
    }

    const char* sql =
        "SELECT domain, action, verdict, confidence, reason, updated_at, inserted_at, expires_at "
        "FROM domain_policy WHERE domain = ? AND (expires_at IS NULL OR expires_at = 0 OR expires_at > ?) LIMIT 1;";

    int64_t now = now_seconds();
    for (const auto& candidate : domain_match_candidates(domain)) {
        sqlite3_stmt* stmt = nullptr;
        if (g_sqlite.prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
            return false;
        }

        bind_text(stmt, 1, candidate);
        g_sqlite.bind_int64(stmt, 2, now);

        bool found = g_sqlite.step(stmt) == SQLITE_ROW;
        if (found) {
            policy.domain = reinterpret_cast<const char*>(g_sqlite.column_text(stmt, 0));
            policy.action = reinterpret_cast<const char*>(g_sqlite.column_text(stmt, 1));
            policy.verdict = reinterpret_cast<const char*>(g_sqlite.column_text(stmt, 2));
            policy.confidence = g_sqlite.column_int(stmt, 3);
            const unsigned char* reason = g_sqlite.column_text(stmt, 4);
            policy.reason = reason != nullptr ? reinterpret_cast<const char*>(reason) : "";
            policy.updated_at = g_sqlite.column_int64(stmt, 5);
            policy.inserted_at = g_sqlite.column_int64(stmt, 6);
            policy.expires_at = g_sqlite.column_int64(stmt, 7);
            g_sqlite.finalize(stmt);
            return true;
        }
        g_sqlite.finalize(stmt);
    }

    return false;
}

bool CacheDatabaseManager::isDomainBlocked(const std::string& domain, DomainPolicy* policy_out) {
    DomainPolicy policy;
    if (!findDomainPolicy(domain, policy)) {
        return false;
    }
    if (policy_out != nullptr) {
        *policy_out = policy;
    }
    return policy.action == "block";
}

std::vector<std::string> CacheDatabaseManager::listBlockedDomains() {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<std::string> domains;
    if (db_ == nullptr) {
        return domains;
    }

    const char* sql =
        "SELECT domain FROM domain_policy "
        "WHERE action = 'block' AND (expires_at IS NULL OR expires_at = 0 OR expires_at > ?) "
        "ORDER BY domain;";

    sqlite3_stmt* stmt = nullptr;
    if (g_sqlite.prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        log_error(std::string("[CacheDB] prepare listBlockedDomains failed: ") + g_sqlite.errmsg(db_));
        return domains;
    }

    g_sqlite.bind_int64(stmt, 1, now_seconds());
    while (g_sqlite.step(stmt) == SQLITE_ROW) {
        const unsigned char* domain = g_sqlite.column_text(stmt, 0);
        if (domain != nullptr) {
            domains.emplace_back(reinterpret_cast<const char*>(domain));
        }
    }
    g_sqlite.finalize(stmt);
    return domains;
}

void CacheDatabaseManager::setPolicyChangedCallback(std::function<void()> callback) {
    std::lock_guard<std::mutex> lock(callback_mutex_);
    policy_changed_callback_ = std::move(callback);
}

void CacheDatabaseManager::refreshSelfWhitelist(const std::string& server_host) {
    std::string host = normalize_domain(server_host);
    if (host.empty() || is_ip_address(host)) {
        return;
    }

    DomainPolicy policy;
    policy.domain = host;
    policy.action = "allow";
    policy.verdict = "safe";
    policy.confidence = 100;
    policy.reason = "Detection server self whitelist";
    policy.updated_at = now_seconds();
    policy.inserted_at = policy.updated_at;
    policy.expires_at = 0;
    upsertDomainPolicy(policy);
    log_info("[CacheDB] Detection server domain whitelisted: " + host);
}

void CacheDatabaseManager::cleanupExpired() {
    bool policy_deleted = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (db_ == nullptr) {
            return;
        }

        int64_t now = now_seconds();
        int64_t old_inserted_at = now - days_to_seconds(retention_days_);
        sqlite3_stmt* stmt = nullptr;

        const char* url_sql = "DELETE FROM url_cache WHERE (expires_at > 0 AND expires_at <= ?) OR inserted_at <= ?;";
        if (g_sqlite.prepare_v2(db_, url_sql, -1, &stmt, nullptr) == SQLITE_OK) {
            g_sqlite.bind_int64(stmt, 1, now);
            g_sqlite.bind_int64(stmt, 2, old_inserted_at);
            g_sqlite.step(stmt);
        }
        g_sqlite.finalize(stmt);

        stmt = nullptr;
        const char* expired_policy_sql =
            "SELECT 1 FROM domain_policy WHERE action != 'allow' AND ((expires_at > 0 AND expires_at <= ?) OR inserted_at <= ?) LIMIT 1;";
        if (g_sqlite.prepare_v2(db_, expired_policy_sql, -1, &stmt, nullptr) == SQLITE_OK) {
            g_sqlite.bind_int64(stmt, 1, now);
            g_sqlite.bind_int64(stmt, 2, old_inserted_at);
            policy_deleted = g_sqlite.step(stmt) == SQLITE_ROW;
        }
        g_sqlite.finalize(stmt);

        stmt = nullptr;
        const char* policy_sql =
            "DELETE FROM domain_policy WHERE action != 'allow' AND ((expires_at > 0 AND expires_at <= ?) OR inserted_at <= ?);";
        if (g_sqlite.prepare_v2(db_, policy_sql, -1, &stmt, nullptr) == SQLITE_OK) {
            g_sqlite.bind_int64(stmt, 1, now);
            g_sqlite.bind_int64(stmt, 2, old_inserted_at);
            g_sqlite.step(stmt);
        }
        g_sqlite.finalize(stmt);
    }

    if (policy_deleted) {
        std::function<void()> callback;
        {
            std::lock_guard<std::mutex> callback_lock(callback_mutex_);
            callback = policy_changed_callback_;
        }
        if (callback) {
            callback();
        }
    }
}

void CacheDatabaseManager::maintenanceLoop() {
    log_info("[CacheDB] Maintenance thread started");
    while (running_) {
        cleanupExpired();
        for (int i = 0; running_ && i < 3600; ++i) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
    }
    log_info("[CacheDB] Maintenance thread stopped");
}
