#include "CacheDatabaseManager.h"
#include "Config.h"
#include "HostsManager.h"
#include "Logger.h"
#include "PcapParser.h"
#include "UrlCheckClient.h"
#include "UrlCheckResult.h"
#include "UrlPolicyManager.h"
#include "UrlUtils.h"

#include <atomic>
#include <csignal>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <chrono>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {
    PcapCaptureAnalyzer* g_analyzer = nullptr;
    std::atomic<bool> g_stop_requested{false};

    void show_program_info() {
        std::cout << R"(
========================================================================================================================
 __      __      ___.   ________          _____                  .___            _________ .__  .__               __
/  \    /  \ ____\_ |__ \______ \   _____/ ____\____   ____    __| _/___________ \_   ___ \|  | |__| ____   _____/  |_
\   \/\/   // __ \| __ \ |    |  \_/ __ \   __\/ __ \ /    \  / __ |/ __ \_  __ \/    \  \/|  | |  |/ __ \ /    \   __\
 \        /\  ___/| \_\ \|    `   \  ___/|  | \  ___/|   |  \/ /_/ \  ___/|  | \/\     \___|  |_|  \  ___/|   |  \  |
  \__/\  /  \___  >___  /_______  /\___  >__|  \___  >___|  /\____ |\___  >__|    \______  /____/__|\___  >___|  /__|
       \/       \/    \/        \/     \/          \/     \/      \/    \/               \/             \/     \/


    WebDefenderClient
    Mobile Traffic Capture And URL Defense Client
========================================================================================================================
)" << std::endl;
    }

    void signal_handler(int) {
        g_stop_requested = true;
        if (g_analyzer != nullptr) {
            g_analyzer->stop();
        }
    }

    void setup_signal_handlers() {
        std::signal(SIGINT, signal_handler);
        std::signal(SIGTERM, signal_handler);
        std::signal(SIGPIPE, SIG_IGN);
    }

    void log_startup_message() {
        log_info("[Main] Start Detection...");
        log_info("[Main] Press Ctrl+C to stop.");
    }

    void sync_hosts_from_database(CacheDatabaseManager& database, HostsManager& hosts_manager) {
        hosts_manager.syncBlockedDomains(database.listBlockedDomains());
    }

    void load_default_block_domains(CacheDatabaseManager& database, const std::vector<std::string>& domains) {
        for (const std::string& domain_value : domains) {
            std::string domain = normalize_domain(domain_value);
            if (domain.empty()) {
                continue;
            }

            DomainPolicy policy;
            policy.domain = domain;
            policy.action = "block";
            policy.verdict = "block";
            policy.confidence = 100;
            policy.reason = "Default block domain from config";
            policy.expires_at = 0;

            if (database.upsertDomainPolicy(policy)) {
                log_info("[Config] Default block domain loaded: " + domain);
            } else {
                log_error("[Config] Failed to load default block domain: " + domain);
            }
        }
    }

    bool start_database(CacheDatabaseManager& database, const AppConfig& config) {
        if (!database.init()) {
            log_error("[Main] Failed to initialize cache database.");
            return false;
        }

        database.refreshSelfWhitelist(config.host);
        load_default_block_domains(database, config.default_block_domains);
        return true;
    }

    void start_hosts_defense(CacheDatabaseManager& database, HostsManager& hosts_manager) {
        hosts_manager.restoreBaseHosts();
        database.setPolicyChangedCallback([&database, &hosts_manager]() {
            sync_hosts_from_database(database, hosts_manager);
        });
        sync_hosts_from_database(database, hosts_manager);
    }

    void start_policy_manager(UrlPolicyManager& policy_manager) {
        policy_manager.start();
    }

    void start_url_check_client(UrlCheckClient& url_check_client) {
        url_check_client.start();
    }

    void run_capture_analyzer(PcapCaptureAnalyzer& analyzer) {
        g_analyzer = &analyzer;
        analyzer.run();
        g_analyzer = nullptr;
    }

    void log_interrupted_if_needed() {
        if (g_stop_requested) {
            log_info("[Main] Interrupted, stopping...");
        }
    }

    class WatchdogGuard {
    public:
        explicit WatchdogGuard(std::string hosts_path)
            : hosts_path_(std::move(hosts_path)) {}

        ~WatchdogGuard() {
            stopNormal();
        }

        WatchdogGuard(const WatchdogGuard&) = delete;
        WatchdogGuard& operator=(const WatchdogGuard&) = delete;

        bool start() {
            monitor_running_ = true;
            if (!spawnWatchdog()) {
                monitor_running_ = false;
                return false;
            }
            monitor_thread_ = std::thread(&WatchdogGuard::monitorLoop, this);
            return true;
        }

        void stopNormal() {
            normal_stopping_ = true;
            notifyNormalExit();
            monitor_running_ = false;

            if (monitor_thread_.joinable()) {
                monitor_thread_.join();
            }

            pid_t pid = watchdog_pid_.exchange(-1);
            if (pid > 0) {
                waitpid(pid, nullptr, 0);
            }
        }

    private:
        bool spawnWatchdog() {
            int pipefd[2];
            if (pipe(pipefd) != 0) {
                log_error(std::string("[Watchdog] pipe failed: ") + std::strerror(errno));
                return false;
            }

            pid_t parent_pid = getpid();
            pid_t pid = fork();
            if (pid < 0) {
                log_error(std::string("[Watchdog] fork failed: ") + std::strerror(errno));
                close(pipefd[0]);
                close(pipefd[1]);
                return false;
            }

            if (pid == 0) {
                close(pipefd[1]);
                std::string parent_pid_text = std::to_string(parent_pid);
                std::string notify_fd_text = std::to_string(pipefd[0]);
                execl(watchdog_path_.c_str(),
                      watchdog_path_.c_str(),
                      "--watchdog",
                      parent_pid_text.c_str(),
                      notify_fd_text.c_str(),
                      hosts_path_.c_str(),
                      nullptr);
                std::cerr << "[Watchdog] Failed to execute watchdog: " << watchdog_path_
                          << " error: " << std::strerror(errno) << std::endl;
                _exit(0);
            }

            close(pipefd[0]);
            notify_fd_ = pipefd[1];
            watchdog_pid_ = pid;
            log_info("[Watchdog] Started watchdog process: " + std::to_string(pid));
            return true;
        }

        void monitorLoop() {
            while (monitor_running_) {
                sendHeartbeat();

                pid_t pid = watchdog_pid_.load();
                if (pid > 0) {
                    int status = 0;
                    pid_t result = waitpid(pid, &status, WNOHANG);
                    if (result == pid && monitor_running_ && !normal_stopping_) {
                        watchdog_pid_ = -1;
                        closeNotifyFd();
                        log_error("[Watchdog] Watchdog process exited unexpectedly, restarting...");
                        spawnWatchdog();
                    }
                }

                for (int i = 0; monitor_running_ && i < 10; ++i) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                }
            }
        }

        void sendHeartbeat() {
            int fd = notify_fd_.load();
            if (fd < 0) {
                return;
            }

            char heartbeat = 'H';
            ssize_t ignored = write(fd, &heartbeat, 1);
            (void)ignored;
        }

        void notifyNormalExit() {
            int fd = notify_fd_.exchange(-1);
            if (fd < 0) {
                return;
            }

            char normal = 'N';
            ssize_t ignored = write(fd, &normal, 1);
            (void)ignored;
            close(fd);
        }

        void closeNotifyFd() {
            int fd = notify_fd_.exchange(-1);
            if (fd >= 0) {
                close(fd);
            }
        }

        std::string hosts_path_;
        std::string watchdog_path_ = "./tools/WebDefenderWatchdog";
        std::atomic<bool> monitor_running_{false};
        std::atomic<bool> normal_stopping_{false};
        std::atomic<pid_t> watchdog_pid_{-1};
        std::atomic<int> notify_fd_{-1};
        std::thread monitor_thread_;
    };

    void stop_runtime_modules(UrlCheckClient& url_check_client,
                              UrlPolicyManager& policy_manager,
                              CacheDatabaseManager& database,
                              HostsManager& hosts_manager,
                              WatchdogGuard& watchdog) {
        url_check_client.stop();
        policy_manager.stop();
        database.stop();
        hosts_manager.restoreBaseHosts();
        watchdog.stopNormal();
    }
} // namespace

int main() {
    show_program_info();
    setup_signal_handlers();
    log_startup_message();

    AppConfig config = load_config();

    CacheDatabaseManager database(config.database_path, config.cache_retention_days);
    if (!start_database(database, config)) {
        return 1;
    }

    HostsManager hosts_manager(config.hosts_path);
    WatchdogGuard watchdog(config.hosts_path);
    watchdog.start();

    start_hosts_defense(database, hosts_manager);
    database.start();

    UrlCheckResultQueue url_check_results;
    UrlPolicyManager policy_manager(url_check_results,
                                    database,
                                    config.block_warn,
                                    config.cache_retention_days);
    start_policy_manager(policy_manager);

    UrlCheckClient url_check_client(config.host,
                                    config.port,
                                    config.api_path,
                                    url_check_results,
                                    database);
    start_url_check_client(url_check_client);

    PcapCaptureAnalyzer analyzer(url_check_client, config.tcpdump_path);
    run_capture_analyzer(analyzer);

    log_interrupted_if_needed();
    stop_runtime_modules(url_check_client, policy_manager, database, hosts_manager, watchdog);

    log_info("[Main] Done.");
    return 0;
}
