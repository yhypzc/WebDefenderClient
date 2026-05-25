#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <poll.h>
#include <string>
#include <sys/types.h>
#include <unistd.h>

namespace {

constexpr const char* BASE_HOSTS_CONTENT =
    "127.0.0.1       localhost\n"
    "::1             ip6-localhost\n";

bool remount_root_read_write() {
    return std::system("mount -o remount,rw / 2>/dev/null") == 0;
}

bool restore_hosts(const std::string& hosts_path) {
    if (!remount_root_read_write()) {
        std::cerr << "[Watchdog] Failed to remount / as read-write, hosts restore may fail.\n";
    }

    std::string temp_path = hosts_path + ".tmp";
    {
        std::ofstream output(temp_path, std::ios::trunc);
        if (!output) {
            std::cerr << "[Watchdog] Failed to open temp hosts file: " << temp_path << '\n';
            return false;
        }
        output << BASE_HOSTS_CONTENT;
        output.flush();
        if (!output) {
            std::cerr << "[Watchdog] Failed to write temp hosts file: " << temp_path << '\n';
            return false;
        }
    }

    if (std::rename(temp_path.c_str(), hosts_path.c_str()) != 0) {
        std::remove(temp_path.c_str());
        std::cerr << "[Watchdog] Failed to replace hosts file: " << hosts_path << '\n';
        return false;
    }

    std::cout << "[Watchdog] Hosts file restored after abnormal main process exit.\n";
    return true;
}

bool parse_int(const char* text, int& value) {
    if (text == nullptr || *text == '\0') {
        return false;
    }

    char* end = nullptr;
    long parsed = std::strtol(text, &end, 10);
    if (end == text || *end != '\0') {
        return false;
    }
    value = static_cast<int>(parsed);
    return true;
}

bool is_process_alive(pid_t pid) {
    if (pid <= 0) {
        return false;
    }
    if (kill(pid, 0) == 0) {
        return true;
    }
    return errno != ESRCH;
}

int run_watchdog(pid_t parent_pid, int notify_fd, const std::string& hosts_path) {
    bool normal_exit = false;

    while (true) {
        pollfd pfd{};
        pfd.fd = notify_fd;
        pfd.events = POLLIN | POLLHUP | POLLERR;

        int rc = poll(&pfd, 1, 1000);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        if (rc > 0) {
            if ((pfd.revents & POLLIN) != 0) {
                char buffer[64];
                ssize_t n = read(notify_fd, buffer, sizeof(buffer));
                if (n > 0) {
                    for (ssize_t i = 0; i < n; ++i) {
                        if (buffer[i] == 'N') {
                            normal_exit = true;
                            break;
                        }
                    }
                    if (normal_exit) {
                        break;
                    }
                    continue;
                }
                break;
            }

            if ((pfd.revents & (POLLHUP | POLLERR)) != 0) {
                break;
            }
        }

        if (!is_process_alive(parent_pid)) {
            break;
        }
    }

    close(notify_fd);

    if (normal_exit) {
        return 0;
    }

    if (!is_process_alive(parent_pid)) {
        restore_hosts(hosts_path);
    }
    return 0;
}

void print_direct_run_message() {
    std::cout << "WebDefenderWatchdog is a background watchdog for WebDefenderClient.\n";
    std::cout << "It is started by WebDefenderClient automatically and does nothing when run directly.\n";
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 5 || std::string(argv[1]) != "--watchdog") {
        print_direct_run_message();
        return 0;
    }

    int parent_pid_value = 0;
    int notify_fd = -1;
    if (!parse_int(argv[2], parent_pid_value) || !parse_int(argv[3], notify_fd)) {
        std::cerr << "[Watchdog] Invalid watchdog arguments.\n";
        return 1;
    }

    std::string hosts_path = argv[4];
    return run_watchdog(static_cast<pid_t>(parent_pid_value), notify_fd, hosts_path);
}
