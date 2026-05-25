#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>

namespace {

    constexpr const char* DEFAULT_HOSTS_PATH = "/system/etc/hosts";

    bool remount_root_read_write() {
        int ret = std::system("mount -o remount,rw / 2>/dev/null");
        return ret == 0;
    }

    bool restore_hosts(const std::string& hosts_path) {
        std::string temp_path = hosts_path + ".tmp";
        {
            std::ofstream output(temp_path, std::ios::trunc);
            if (!output) {
                std::cerr << "[RestoreHosts] Failed to open temp hosts file: " << temp_path << '\n';
                return false;
            }

            output << "127.0.0.1       localhost\n";
            output << "::1             ip6-localhost\n";
            output.flush();
            if (!output) {
                std::cerr << "[RestoreHosts] Failed to write temp hosts file: " << temp_path << '\n';
                return false;
            }
        }

        if (std::rename(temp_path.c_str(), hosts_path.c_str()) != 0) {
            std::remove(temp_path.c_str());
            std::cerr << "[RestoreHosts] Failed to replace hosts file: " << hosts_path << '\n';
            return false;
        }

        return true;
    }

} // namespace

int main(int argc, char** argv) {
    std::string hosts_path = argc > 1 ? argv[1] : DEFAULT_HOSTS_PATH;
    std::cout<<"\n**Restore Hosts For WebDefenderClient**\n"<<std::endl;
    std::cout << "[RestoreHosts] Remounting / as read-write...\n";
    if (!remount_root_read_write()) {
        std::cerr << "[RestoreHosts] Failed to remount / as read-write, hosts restore aborted.\n";
        return 1;
    }

    std::cout << "[RestoreHosts] Restoring hosts file: " << hosts_path << '\n';
    if (!restore_hosts(hosts_path)) {
        return 2;
    }

    std::cout << "[RestoreHosts] Hosts file restored successfully.\n";
    return 0;
}
