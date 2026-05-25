#include "CacheDatabaseManager.h"
#include "Logger.h"
#include "UrlCheckResult.h"
#include "UrlCheckClient.h"
#include "UrlUtils.h"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <netdb.h>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <utility>

namespace {
int64_t now_seconds() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}
} // namespace

UrlCheckClient::UrlCheckClient(std::string host,
                               uint16_t port,
                               std::string path,
                               UrlCheckResultQueue& result_queue,
                               CacheDatabaseManager& database)
    : host_(std::move(host)),
      port_(port),
      path_(std::move(path)),
      result_queue_(result_queue),
      database_(database) {}

UrlCheckClient::~UrlCheckClient() {
    stop();
}

const std::string& UrlCheckClient::host() const {
    return host_;
}

uint16_t UrlCheckClient::port() const {
    return port_;
}

bool UrlCheckClient::isSelfUrl(const std::string& url) const {
    return url.find(host_) != std::string::npos;
}

void UrlCheckClient::start() {
    bool expected = false;
    if (!running_.compare_exchange_strong(expected, true)) {
        return;
    }

    worker_ = std::thread(&UrlCheckClient::workerLoop, this);
}

void UrlCheckClient::requestStop() {
    bool expected = true;
    if (!running_.compare_exchange_strong(expected, false)) {
        return;
    }

    size_t dropped = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        dropped = queue_.size();
        std::queue<UrlTask> empty;
        queue_.swap(empty);
    }

    if (dropped > 0) {
        log_info("[URL Check] dropped pending tasks on stop: " + std::to_string(dropped));
    }

    cv_.notify_all();
}

void UrlCheckClient::stop() {
    requestStop();
    if (worker_.joinable()) {
        worker_.join();
    }
}

void UrlCheckClient::submit(std::string url, std::string conn_key) {
    if (!running_) {
        return;
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        queue_.push(UrlTask{std::move(url), std::move(conn_key)});
    }
    cv_.notify_one();
}

void UrlCheckClient::workerLoop() {
    log_info("[URL Check] start worker loop...");
    while (true) {
        UrlTask task;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            cv_.wait(lock, [this] {
                return !running_ || !queue_.empty();
            });

            if (!running_) {
                break;
            }

            if (queue_.empty()) {
                continue;
            }

            task = std::move(queue_.front());
            queue_.pop();
        }

        log_info("[URL Check] submit: " + task.url + " conn: " + task.conn_key);
        std::string domain = extract_domain_from_url(task.url);
        if (database_.hasValidUrlCache(task.url, domain)) {
            continue;
        }

        std::string response;
        bool ok = checkUrl(task.url, response);
        log_info("[URL Check] check result: " + response);
        if (!ok) {
            UrlCheckResult failed;
            failed.request_url = task.url;
            failed.domain = domain;
            failed.success = false;
            failed.error = response;
            failed.checked_at = now_seconds();
            result_queue_.push(std::move(failed));
            continue;
        }

        auto parsed = parse_url_check_response(task.url, response);
        if (!parsed.has_value()) {
            UrlCheckResult failed;
            failed.request_url = task.url;
            failed.domain = domain;
            failed.success = false;
            failed.error = "parse response failed";
            failed.checked_at = now_seconds();
            result_queue_.push(std::move(failed));
            continue;
        }

        result_queue_.push(std::move(*parsed));
    }
}

bool UrlCheckClient::checkUrl(const std::string& url, std::string& response_out) const {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    addrinfo* result = nullptr;
    std::string port = std::to_string(port_);
    int gai_ret = getaddrinfo(host_.c_str(), port.c_str(), &hints, &result);
    if (gai_ret != 0) {
        response_out = std::string("getaddrinfo failed: ") + gai_strerror(gai_ret);
        return false;
    }

    int fd = -1;
    for (addrinfo* rp = result; rp != nullptr; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) {
            continue;
        }

        timeval timeout{};
        timeout.tv_sec = 3;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

        if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) {
            break;
        }

        close(fd);
        fd = -1;
    }
    freeaddrinfo(result);

    if (fd < 0) {
        response_out = "connect failed";
        return false;
    }

    std::string body = "{\"url\":\"" + jsonEscape(url) + "\"}";
    std::string request =
        "POST " + path_ + " HTTP/1.1\r\n"
        "Host: " + host_ + ":" + std::to_string(port_) + "\r\n"
        "Content-Type: application/json\r\n"
        "Accept: application/json\r\n"
        "Connection: close\r\n"
        "Content-Length: " + std::to_string(body.size()) + "\r\n"
        "\r\n" +
        body;

    size_t sent = 0;
    while (sent < request.size()) {
        ssize_t n = send(fd, request.data() + sent, request.size() - sent, 0);
        if (n <= 0) {
            close(fd);
            response_out = "send failed";
            return false;
        }
        sent += static_cast<size_t>(n);
    }

    std::string raw_response;
    char buf[4096];
    while (true) {
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n > 0) {
            raw_response.append(buf, static_cast<size_t>(n));
        } else {
            break;
        }
    }
    close(fd);

    size_t body_pos = raw_response.find("\r\n\r\n");
    if (body_pos != std::string::npos) {
        response_out = raw_response.substr(body_pos + 4);
    } else {
        response_out = raw_response;
    }
    return !response_out.empty();
}

std::string UrlCheckClient::jsonEscape(const std::string& value) {
    std::string escaped;
    escaped.reserve(value.size() + 8);
    for (unsigned char ch : value) {
        switch (ch) {
            case '\\':
                escaped += "\\\\";
                break;
            case '"':
                escaped += "\\\"";
                break;
            case '\b':
                escaped += "\\b";
                break;
            case '\f':
                escaped += "\\f";
                break;
            case '\n':
                escaped += "\\n";
                break;
            case '\r':
                escaped += "\\r";
                break;
            case '\t':
                escaped += "\\t";
                break;
            default:
                if (ch < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", ch);
                    escaped += buf;
                } else {
                    escaped.push_back(static_cast<char>(ch));
                }
                break;
        }
    }
    return escaped;
}
