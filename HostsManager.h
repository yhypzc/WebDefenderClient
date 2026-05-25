#pragma once

#include <mutex>
#include <string>
#include <vector>

class HostsManager {
public:
    explicit HostsManager(std::string hosts_path = "/system/etc/hosts");

    static bool restoreBaseHostsFile(const std::string& hosts_path = "/system/etc/hosts");

    bool restoreBaseHosts();
    bool syncBlockedDomains(const std::vector<std::string>& domains);

private:
    bool writeHostsFile(const std::vector<std::string>& lines);

    std::string hosts_path_;
    std::mutex mutex_;
};
