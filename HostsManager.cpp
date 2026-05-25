#include "HostsManager.h"

#include "Logger.h"
#include "UrlUtils.h"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <set>
#include <utility>


namespace {

std::vector<std::string> base_hosts_lines() {
    return {
        "127.0.0.1       localhost",
        "::1             ip6-localhost"
    };
}

} // namespace

HostsManager::HostsManager(std::string hosts_path) : hosts_path_(std::move(hosts_path)) {
    int ret = system("mount -o remount,rw / 2>/dev/null");
    if (ret == 0) {
        log_info("[Hosts] Successfully remounted / as read-write");
        //restoreBaseHosts();
    } else {
        log_error("[Hosts] Failed to remount / as read-write, hosts defense may be ineffective!");
    }
}

bool HostsManager::restoreBaseHostsFile(const std::string& hosts_path) {
    HostsManager manager(hosts_path);
    return manager.restoreBaseHosts();
}

bool HostsManager::restoreBaseHosts() {
    std::lock_guard<std::mutex> lock(mutex_);
    bool ok = writeHostsFile(base_hosts_lines());
    if (ok) {
        log_info("[Hosts] Restored base hosts file: " + hosts_path_);
    }
    return ok;
}

bool HostsManager::syncBlockedDomains(const std::vector<std::string>& domains) {
    std::lock_guard<std::mutex> lock(mutex_);

    std::set<std::string> normalized_domains;



    for (const std::string& value : domains) {
        std::string domain = normalize_domain(value);
        if (!domain.empty() && !is_ip_address(domain)) {
            normalized_domains.insert(std::move(domain));
        }
    }

    std::vector<std::string> lines = base_hosts_lines();
    for (const std::string& domain : normalized_domains) {
        lines.push_back("127.0.0.1       " + domain);
        lines.push_back("::1             " + domain);
    }

    bool ok = writeHostsFile(lines);
    if (ok) {
        log_info("[Hosts] Synced blocked domains to hosts: " + std::to_string(normalized_domains.size()));
    }
    return ok;
}

bool HostsManager::writeHostsFile(const std::vector<std::string>& lines) {
    
    std::filesystem::path hosts_path(hosts_path_);
    if (hosts_path.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(hosts_path.parent_path(), ec);
        if (ec) {
            log_error("[Hosts] Failed to create hosts directory: " + ec.message());
            return false;
        }
    }

    std::string temp_path = hosts_path_ + ".tmp";
    {
        std::ofstream output(temp_path, std::ios::trunc);
        if (!output) {
            log_error("[Hosts] Failed to open temp hosts file: " + temp_path);
            return false;
        }
        for (const std::string& line : lines) {
            output << line << '\n';
        }
        output.flush();
        if (!output) {
            log_error("[Hosts] Failed to write temp hosts file: " + temp_path);
            return false;
        }
    }

    if (std::rename(temp_path.c_str(), hosts_path_.c_str()) != 0) {
        std::remove(temp_path.c_str());
        log_error("[Hosts] Failed to replace hosts file: " + hosts_path_);
        return false;
    }

    return true;
}
