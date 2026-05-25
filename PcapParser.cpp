#include "Logger.h"
#include "PcapParser.h"
#include "UrlCheckClient.h"

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cctype>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iomanip>
#include <iostream>
#include <map>
#include <mutex>
#include <queue>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

#pragma pack(push, 1)
struct PcapHeader {
    uint32_t magic_number;
    uint16_t version_major;
    uint16_t version_minor;
    int32_t thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t network;
};

struct PcapRecordHeader {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;
    uint32_t orig_len;
};

struct LinuxSllHeader {
    uint16_t packet_type;
    uint16_t arphrd_type;
    uint16_t link_addr_len;
    uint8_t link_addr[8];
    uint16_t protocol;
};

struct IpHeader {
    uint8_t version_ihl;
    uint8_t tos;
    uint16_t total_length;
    uint16_t identification;
    uint16_t flags_offset;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t checksum;
    uint32_t src_addr;
    uint32_t dst_addr;
};

struct TcpHeader {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq_num;
    uint32_t ack_num;
    uint8_t data_offset;
    uint8_t flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent_ptr;
};
#pragma pack(pop)

constexpr uint32_t LINKTYPE_LINUX_SLL = 113;
constexpr uint8_t TCP_FIN = 0x01;
constexpr uint8_t TCP_SYN = 0x02;
constexpr uint8_t TCP_RST = 0x04;
constexpr uint8_t TCP_PSH = 0x08;
constexpr uint8_t TCP_ACK = 0x10;
constexpr uint8_t TCP_URG = 0x20;
constexpr uint8_t TLS_CHANGE_CIPHER_SPEC = 0x14;
constexpr uint8_t TLS_HANDSHAKE = 0x16;
constexpr uint8_t TLS_APPLICATION_DATA = 0x17;
constexpr uint8_t TLS_CLIENT_HELLO = 0x01;
constexpr uint8_t TLS_SERVER_HELLO = 0x02;

struct ConnectionState {
    int tcp_state = 0;
    bool is_tls = false;
    std::vector<uint8_t> client_random;
    std::vector<uint8_t> server_random;
    std::vector<uint8_t> encrypted_premaster;
    bool handshake_complete = false;
    bool in_http_response_body = false;
    size_t http_response_body_remaining = 0;
    uint32_t seq_num = 0;
    uint32_t ack_num = 0;
};

template <typename... Args>
std::string make_message(Args&&... args) {
    std::ostringstream oss;
    (oss << ... << std::forward<Args>(args));
    return oss.str();
}

class DataQueue {
public:
    void push(std::vector<uint8_t>&& data) {
        if (data.empty()) {
            return;
        }

        std::lock_guard<std::mutex> lock(mtx_);
        queue_.push(std::move(data));
        cv_.notify_one();
    }

    bool pop(std::vector<uint8_t>& data) {
        std::unique_lock<std::mutex> lock(mtx_);
        cv_.wait(lock, [this] { return !queue_.empty() || done_; });
        if (queue_.empty()) {
            return false;
        }

        data = std::move(queue_.front());
        queue_.pop();
        return true;
    }

    bool try_pop(std::vector<uint8_t>& data) {
        std::lock_guard<std::mutex> lock(mtx_);
        if (queue_.empty()) {
            return false;
        }

        data = std::move(queue_.front());
        queue_.pop();
        return true;
    }

    void set_done() {
        std::lock_guard<std::mutex> lock(mtx_);
        done_ = true;
        cv_.notify_all();
    }

private:
    std::queue<std::vector<uint8_t>> queue_;
    std::mutex mtx_;
    std::condition_variable cv_;
    bool done_ = false;
};

class PcapStreamParser {
public:
    uint32_t network() const {
        return network_;
    }

    std::vector<std::vector<uint8_t>> process(const std::vector<uint8_t>& new_data) {
        std::vector<std::vector<uint8_t>> packets;
        buffer_.insert(buffer_.end(), new_data.begin(), new_data.end());

        size_t offset = 0;
        if (!header_parsed_) {
            if (buffer_.size() < sizeof(PcapHeader)) {
                return packets;
            }

            const auto* hdr = reinterpret_cast<const PcapHeader*>(buffer_.data());
            if (hdr->magic_number == 0xa1b2c3d4) {
                need_swap_ = false;
            } else if (hdr->magic_number == 0xd4c3b2a1) {
                need_swap_ = true;
            } else {
                auto magic_pos = std::find_if(buffer_.begin(), buffer_.end(), [](uint8_t value) {
                    return value == 0xd4 || value == 0xa1;
                });
                buffer_.erase(buffer_.begin(), magic_pos);
                return packets;
            }

            snaplen_ = read32(hdr->snaplen);
            network_ = read32(hdr->network);
            log_info(make_message("[Parser] Header OK - Link: ", network_,
                                  ", Snaplen: ", snaplen_,
                                  ", Swap: ", (need_swap_ ? "yes" : "no")));

            header_parsed_ = true;
            offset = sizeof(PcapHeader);
        }

        while (offset + sizeof(PcapRecordHeader) <= buffer_.size()) {
            const auto* rec = reinterpret_cast<const PcapRecordHeader*>(buffer_.data() + offset);
            uint32_t incl_len = read32(rec->incl_len);
            if (incl_len == 0 || incl_len > 65536) {
                ++offset;
                continue;
            }

            size_t record_size = sizeof(PcapRecordHeader) + incl_len;
            if (offset + record_size > buffer_.size()) {
                break;
            }

            packets.emplace_back(
                buffer_.begin() + offset + sizeof(PcapRecordHeader),
                buffer_.begin() + offset + record_size
            );
            offset += record_size;
        }

        if (offset > 0) {
            buffer_.erase(buffer_.begin(), buffer_.begin() + offset);
        }
        return packets;
    }

private:
    uint32_t read32(uint32_t value) const {
        if (!need_swap_) {
            return value;
        }
        return ((value & 0xFF) << 24) | ((value & 0xFF00) << 8) |
               ((value & 0xFF0000) >> 8) | ((value & 0xFF000000) >> 24);
    }

    std::vector<uint8_t> buffer_;
    bool header_parsed_ = false;
    uint32_t snaplen_ = 0;
    uint32_t network_ = 0;
    bool need_swap_ = false;
};

std::string ip_to_string(uint32_t ip) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                  (ip >> 24) & 0xFF, (ip >> 16) & 0xFF,
                  (ip >> 8) & 0xFF, ip & 0xFF);
    return std::string(buf);
}

std::string tcp_flags_to_string(uint8_t flags) {
    std::string result;
    if (flags & TCP_SYN) result += "SYN ";
    if (flags & TCP_ACK) result += "ACK ";
    if (flags & TCP_FIN) result += "FIN ";
    if (flags & TCP_RST) result += "RST ";
    if (flags & TCP_PSH) result += "PSH ";
    if (flags & TCP_URG) result += "URG ";
    return result.empty() ? "NONE" : result;
}

std::string normalize_http_url(const std::string& host, const std::string& uri) {
    if (uri.rfind("http://", 0) == 0 || uri.rfind("https://", 0) == 0) {
        return uri;
    }

    std::string path = uri.empty() ? "/" : uri;
    if (path.front() != '/') {
        path.insert(path.begin(), '/');
    }
    return "http://" + host + path;
}

bool parse_tcp_packet(const std::vector<uint8_t>& packet,
                      uint32_t link_type,
                      uint32_t& src_ip,
                      uint32_t& dst_ip,
                      uint16_t& src_port,
                      uint16_t& dst_port,
                      uint8_t& tcp_flags,
                      uint32_t& seq_num,
                      uint32_t& ack_num,
                      const uint8_t*& payload,
                      size_t& payload_len) {
    size_t offset = 0;
    if (link_type == LINKTYPE_LINUX_SLL) {
        if (packet.size() < sizeof(LinuxSllHeader)) {
            return false;
        }
        const auto* sll = reinterpret_cast<const LinuxSllHeader*>(packet.data());
        if (ntohs(sll->protocol) != 0x0800) {
            return false;
        }
        offset = sizeof(LinuxSllHeader);
    } else {
        if (packet.size() < 14) {
            return false;
        }
        uint16_t eth_type = (packet[12] << 8) | packet[13];
        if (eth_type != 0x0800) {
            return false;
        }
        offset = 14;
    }

    if (packet.size() < offset + sizeof(IpHeader)) {
        return false;
    }

    const uint8_t* ip_data = packet.data() + offset;
    size_t ip_len = packet.size() - offset;
    const auto* ip_hdr = reinterpret_cast<const IpHeader*>(ip_data);
    size_t ip_hdr_len = (ip_hdr->version_ihl & 0x0F) * 4;
    if (ip_hdr_len < 20 || ip_len < ip_hdr_len || ip_hdr->protocol != 6) {
        return false;
    }

    const uint8_t* tcp_data = ip_data + ip_hdr_len;
    size_t tcp_len = ip_len - ip_hdr_len;
    if (tcp_len < sizeof(TcpHeader)) {
        return false;
    }

    const auto* tcp_hdr = reinterpret_cast<const TcpHeader*>(tcp_data);
    size_t tcp_hdr_len = ((tcp_hdr->data_offset & 0xF0) >> 4) * 4;
    if (tcp_hdr_len < 20 || tcp_len < tcp_hdr_len) {
        return false;
    }

    src_ip = ntohl(ip_hdr->src_addr);
    dst_ip = ntohl(ip_hdr->dst_addr);
    src_port = ntohs(tcp_hdr->src_port);
    dst_port = ntohs(tcp_hdr->dst_port);
    tcp_flags = tcp_hdr->flags;
    seq_num = ntohl(tcp_hdr->seq_num);
    ack_num = ntohl(tcp_hdr->ack_num);
    payload = tcp_data + tcp_hdr_len;
    payload_len = tcp_len - tcp_hdr_len;
    return true;
}

std::string parse_client_hello(const uint8_t* data, size_t len, ConnectionState& conn) {
    if (len < 38) {
        return {};
    }

    conn.client_random.assign(data + 2, data + 34);

    uint8_t session_id_len = data[34];
    size_t offset = 35 + session_id_len;
    if (offset + 2 > len) {
        conn.is_tls = true;
        return {};
    }

    uint16_t cipher_suites_len = (data[offset] << 8) | data[offset + 1];
    offset += 2 + cipher_suites_len;
    if (offset + 1 > len) {
        conn.is_tls = true;
        return {};
    }

    uint8_t comp_methods_len = data[offset];
    offset += 1 + comp_methods_len;
    if (offset + 2 > len) {
        conn.is_tls = true;
        return {};
    }

    uint16_t extensions_len = (data[offset] << 8) | data[offset + 1];
    offset += 2;
    size_t ext_end = std::min(offset + extensions_len, len);
    std::string sni;
    while (offset + 4 <= ext_end) {
        uint16_t ext_type = (data[offset] << 8) | data[offset + 1];
        uint16_t ext_len = (data[offset + 2] << 8) | data[offset + 3];
        offset += 4;
        if (offset + ext_len > ext_end) {
            break;
        }

        if (ext_type == 0x0000 && ext_len >= 5) {
            size_t sni_offset = offset + 2;
            uint8_t name_type = data[sni_offset];
            uint16_t name_len = (data[sni_offset + 1] << 8) | data[sni_offset + 2];
            sni_offset += 3;
            if (name_type == 0 && sni_offset + name_len <= offset + ext_len) {
                std::string server_name(reinterpret_cast<const char*>(data + sni_offset), name_len);
                log_info("[SNI] " + server_name);
                sni = server_name;
            }
        }
        offset += ext_len;
    }
    conn.is_tls = true;
    return sni;
}

std::string parse_tls_record(const uint8_t* data, size_t len, ConnectionState& conn) {
    size_t offset = 0;
    std::string sni;
    while (offset + 5 <= len) {
        uint8_t content_type = data[offset];
        uint16_t length = (data[offset + 3] << 8) | data[offset + 4];
        if (offset + 5 + length > len) {
            break;
        }

        if (content_type == TLS_HANDSHAKE) {
            const uint8_t* handshake_data = data + offset + 5;
            size_t hs_offset = 0;
            while (hs_offset + 4 <= length) {
                uint8_t hs_type = handshake_data[hs_offset];
                uint32_t hs_len = (handshake_data[hs_offset + 1] << 16) |
                                  (handshake_data[hs_offset + 2] << 8) |
                                  handshake_data[hs_offset + 3];
                if (hs_offset + 4 + hs_len > length) {
                    break;
                }

                if (hs_type == TLS_CLIENT_HELLO) {
                    std::string parsed_sni = parse_client_hello(handshake_data + hs_offset + 4, hs_len, conn);
                    if (!parsed_sni.empty()) {
                        sni = std::move(parsed_sni);
                    }
                } else if (hs_type == TLS_SERVER_HELLO && hs_len >= 38) {
                    conn.server_random.assign(
                        handshake_data + hs_offset + 6,
                        handshake_data + hs_offset + 38
                    );
                }
                hs_offset += 4 + hs_len;
            }
        } else if (content_type == TLS_CHANGE_CIPHER_SPEC) {
            conn.handshake_complete = true;
        } else if (content_type == TLS_APPLICATION_DATA) {
            conn.is_tls = true;
        }

        offset += 5 + length;
    }
    return sni;
}

bool parse_http_request(const uint8_t* payload,
                        size_t payload_len,
                        const std::string& conn_key,
                        std::string& detected_url) {
    std::string http_data(reinterpret_cast<const char*>(payload), payload_len);
    static const char* methods[] = {
        "GET ", "POST ", "PUT ", "DELETE ", "HEAD ",
        "OPTIONS ", "CONNECT ", "TRACE ", "PATCH "
    };

    std::string http_method;
    for (const char* method : methods) {
        if (http_data.rfind(method, 0) == 0) {
            http_method.assign(method, std::strlen(method) - 1);
            break;
        }
    }
    if (http_method.empty()) {
        return false;
    }

    size_t line_end = http_data.find("\r\n");
    if (line_end == std::string::npos) {
        line_end = http_data.find('\n');
    }
    if (line_end == std::string::npos) {
        return true;
    }

    std::string request_line = http_data.substr(0, line_end);
    size_t method_end = request_line.find(' ');
    size_t uri_end = request_line.find(' ', method_end + 1);
    if (method_end == std::string::npos || uri_end == std::string::npos) {
        return true;
    }

    std::string uri = request_line.substr(method_end + 1, uri_end - method_end - 1);
    log_info("[TLS] NOT tls. conn:  " + conn_key +
             " method: " + http_method +
             " URI: " + uri);

    std::string host;
    size_t host_pos = http_data.find("Host: ");
    if (host_pos != std::string::npos) {
        size_t host_start = host_pos + 6;
        size_t host_end = http_data.find("\r\n", host_start);
        if (host_end == std::string::npos) {
            host_end = http_data.find('\n', host_start);
        }
        if (host_end != std::string::npos) {
            host = http_data.substr(host_start, host_end - host_start);
            if (!host.empty() && host.back() == '\r') {
                host.pop_back();
            }
        }
    }

    if (!host.empty()) {
        log_info("[SNI] " + host);
        detected_url = normalize_http_url(host, uri);
    }


    size_t header_end = http_data.find("\r\n\r\n");
    size_t body_start = std::string::npos;
    if (header_end != std::string::npos) {
        body_start = header_end + 4;
    } else {
        header_end = http_data.find("\n\n");
        if (header_end != std::string::npos) {
            body_start = header_end + 2;
        }
    }
    
    if (body_start != std::string::npos && body_start < http_data.size()) {
        size_t body_len = http_data.size() - body_start;
        size_t content_length_pos = http_data.find("Content-Length:");
        if (content_length_pos != std::string::npos && content_length_pos < body_start) {
            size_t value_start = content_length_pos + std::strlen("Content-Length:");
            while (value_start < body_start &&
                   (http_data[value_start] == ' ' || http_data[value_start] == '\t')) {
                ++value_start;
            }

            size_t value_end = http_data.find_first_of("\r\n", value_start);
            if (value_end != std::string::npos && value_end <= body_start) {
                try {
                    size_t declared_len = static_cast<size_t>(
                        std::stoul(http_data.substr(value_start, value_end - value_start))
                    );
                    body_len = std::min(body_len, declared_len);
                } catch (const std::exception&) {
                    // Keep the captured payload length if the header is malformed.
                }
            }
        }
        
        if (body_len > 0) {
            constexpr size_t max_body_output = 2048;
            size_t output_len = std::min(body_len, max_body_output);
            std::string body = http_data.substr(body_start, output_len);
            std::string printable_body;
            printable_body.reserve(body.size());
            for (unsigned char ch : body) {
                if (ch == '\r') {
                    printable_body += "\\r";
                } else if (ch == '\n') {
                    printable_body += "\\n";
                } else if (ch == '\t') {
                    printable_body += "\\t";
                } else if (std::isprint(ch)) {
                    printable_body.push_back(static_cast<char>(ch));
                } else {
                    char escaped[5];
                    std::snprintf(escaped, sizeof(escaped), "\\x%02X", ch);
                    printable_body += escaped;
                }
            }

            log_info(make_message("[HTTP Body] length: ", body_len,
                                  " captured: ", output_len));
            std::string body_log = "[HTTP Body] " + printable_body;
            
            if (body_len > output_len) {
                body_log += "...";
            }
            log_info(body_log);
        }
    }
    return true;
}

std::string printable_http_body(std::string_view body) {
    std::string printable_body;
    printable_body.reserve(body.size());
    for (unsigned char ch : body) {
        if (ch == '\r') {
            printable_body += "\\r";
        } else if (ch == '\n') {
            printable_body += "\\n";
        } else if (ch == '\t') {
            printable_body += "\\t";
        } else if (std::isprint(ch)) {
            printable_body.push_back(static_cast<char>(ch));
        } else {
            char escaped[5];
            std::snprintf(escaped, sizeof(escaped), "\\x%02X", ch);
            printable_body += escaped;
        }
    }
    return printable_body;
}

void print_http_body(const std::string& label,
                     std::string_view body,
                     size_t declared_or_captured_len) {
    if (body.empty()) {
        return;
    }

    size_t maxsize = 256;
    size_t output_len = std::min(body.size(), maxsize);
    std::string printable_body = printable_http_body(body.substr(0, output_len));

    log_info(make_message("[", label, "] length: ", declared_or_captured_len,
                          " captured: ", output_len));
    std::string body_log = "[" + label + "] " + printable_body;
    
    if (body.size() > output_len || declared_or_captured_len > output_len) {
        body_log += "...";
    }
    log_info(body_log);
}

size_t find_http_body_start(const std::string& http_data) {
    size_t header_end = http_data.find("\r\n\r\n");
    if (header_end != std::string::npos) {
        return header_end + 4;
    }

    header_end = http_data.find("\n\n");
    if (header_end != std::string::npos) {
        return header_end + 2;
    }

    return std::string::npos;
}

bool find_content_length(const std::string& headers, size_t& content_length) {
    size_t pos = headers.find("Content-Length:");
    if (pos == std::string::npos) {
        pos = headers.find("content-length:");
    }
    if (pos == std::string::npos) {
        return false;
    }

    size_t value_start = headers.find(':', pos);
    if (value_start == std::string::npos) {
        return false;
    }
    ++value_start;
    while (value_start < headers.size() &&
           (headers[value_start] == ' ' || headers[value_start] == '\t')) {
        ++value_start;
    }

    size_t value_end = headers.find_first_of("\r\n", value_start);
    std::string value = headers.substr(value_start, value_end - value_start);
    try {
        content_length = static_cast<size_t>(std::stoul(value));
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

bool parse_http_response(const uint8_t* payload,
                         size_t payload_len,
                         const std::string& conn_key,
                         ConnectionState& conn) {
    if (conn.in_http_response_body) {
        size_t body_len = payload_len;
        if (conn.http_response_body_remaining > 0) {
            body_len = std::min(body_len, conn.http_response_body_remaining);
            conn.http_response_body_remaining -= body_len;
            if (conn.http_response_body_remaining == 0) {
                conn.in_http_response_body = false;
            }
        }

        std::string_view body(reinterpret_cast<const char*>(payload), body_len);
        print_http_body("HTTP Response Body", body, body_len);
        return true;
    }

    std::string http_data(reinterpret_cast<const char*>(payload), payload_len);
    if (http_data.rfind("HTTP/1.", 0) != 0) {
        return false;
    }

    size_t line_end = http_data.find("\r\n");
    if (line_end == std::string::npos) {
        line_end = http_data.find('\n');
    }
    if (line_end == std::string::npos) {
        return true;
    }

    std::string status_line = http_data.substr(0, line_end);
    log_info("[HTTP Response] NOT tls. conn: " + conn_key +
             " status: " + status_line);

    size_t body_start = find_http_body_start(http_data);
    if (body_start == std::string::npos) {
        return true;
    }

    std::string headers = http_data.substr(0, body_start);
    size_t content_length = 0;
    bool has_content_length = find_content_length(headers, content_length);
    size_t captured_body_len = http_data.size() - body_start;
    size_t body_len = captured_body_len;
    if (has_content_length) {
        body_len = std::min(captured_body_len, content_length);
    }

    if (body_len > 0) {
        std::string_view body(http_data.data() + body_start, body_len);
        print_http_body("HTTP Response Body", body, has_content_length ? content_length : body_len);
    }

    if (has_content_length && content_length > captured_body_len) {
        conn.in_http_response_body = true;
        conn.http_response_body_remaining = content_length - captured_body_len;
    }

    return true;
}

} // namespace

struct PcapCaptureAnalyzer::Impl {
    explicit Impl(UrlCheckClient& url_check_client_ref, std::string tcpdump_path_value)
        : url_check_client(url_check_client_ref), tcpdump_path(std::move(tcpdump_path_value)) {}

    void run() {
        running = true;
        std::thread capture_thread(&Impl::capture_loop, this);
        std::thread parse_thread(&Impl::parse_loop, this);
        std::thread analyze_thread(&Impl::analyze_loop, this);

        capture_thread.join();
        parse_thread.join();
        analyze_thread.join();
    }

    void stop() {
        running = false;
    }

    void capture_loop() {
        log_info("[Generate] Starting tcpdump...");

        int pipefd[2];
        if (pipe(pipefd) == -1) {
            log_error("[Generate] Pipe failed");
            raw_queue.set_done();
            return;
        }

        pid_t pid = fork();
        if (pid == -1) {
            log_error("[Generate] Fork failed");
            close(pipefd[0]);
            close(pipefd[1]);
            raw_queue.set_done();
            return;
        }

        if (pid == 0) {
            close(pipefd[0]);
            dup2(pipefd[1], STDOUT_FILENO);
            dup2(pipefd[1], STDERR_FILENO);
            close(pipefd[1]);
            execlp(tcpdump_path.c_str(), tcpdump_path.c_str(),
                   "-i", "any",
                   "-s", "0",
                   "-U",
                   "-w", "-",
                   "tcp",
                   nullptr);
            log_error("[Generate] Failed to execute tcpdump");
            std::exit(1);
        }

        close(pipefd[1]);
        tcpdump_pid = pid;

        int flags = fcntl(pipefd[0], F_GETFL, 0);
        fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK);

        std::vector<uint8_t> buffer(65536);
        size_t total_bytes = 0;
        log_info("[Generate] Reading from pipe...");

        while (running) {
            int status = 0;
            pid_t result = waitpid(pid, &status, WNOHANG);
            if (result == pid) {
                log_info("[Generate] tcpdump exited");
                break;
            }

            ssize_t bytes_read = read(pipefd[0], buffer.data(), buffer.size());
            if (bytes_read > 0) {
                total_bytes += static_cast<size_t>(bytes_read);
                raw_queue.push(std::vector<uint8_t>(buffer.begin(), buffer.begin() + bytes_read));
            } else if (bytes_read == 0) {
                break;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            } else {
                break;
            }
        }

        if (!running && pid > 0) {
            kill(pid, SIGTERM);
            waitpid(pid, nullptr, 0);
        }

        while (true) {
            ssize_t bytes_read = read(pipefd[0], buffer.data(), buffer.size());
            if (bytes_read <= 0) {
                break;
            }
            total_bytes += static_cast<size_t>(bytes_read);
            raw_queue.push(std::vector<uint8_t>(buffer.begin(), buffer.begin() + bytes_read));
        }

        close(pipefd[0]);
        tcpdump_pid = -1;
        log_info(make_message("[Generate] Total received: ", total_bytes, " bytes"));
        raw_queue.set_done();
    }

    void parse_loop() {
        log_info("[Parse] Starting parser...");

        PcapStreamParser parser;
        std::vector<uint8_t> raw_data;
        int total_packets = 0;
        while (raw_queue.pop(raw_data)) {
            auto packets = parser.process(raw_data);
            link_type = parser.network();
            for (auto& packet : packets) {
                packet_queue.push(std::move(packet));
                ++total_packets;
            }
        }

        while (raw_queue.try_pop(raw_data)) {
            auto packets = parser.process(raw_data);
            link_type = parser.network();
            for (auto& packet : packets) {
                packet_queue.push(std::move(packet));
                ++total_packets;
            }
        }

        log_info(make_message("[Parse] Finished. Total packets: ", total_packets));
        packet_queue.set_done();
    }

    void analyze_loop() {
        log_info("[GetData] Waiting for packets...");

        std::vector<uint8_t> packet;
        int packet_num = 0;
        std::set<std::string> logged_connections;
        while (packet_queue.pop(packet)) {
            ++packet_num;

            uint32_t src_ip = 0;
            uint32_t dst_ip = 0;
            uint16_t src_port = 0;
            uint16_t dst_port = 0;
            uint8_t tcp_flags = 0;
            uint32_t seq_num = 0;
            uint32_t ack_num = 0;
            const uint8_t* payload = nullptr;
            size_t payload_len = 0;

            if (!parse_tcp_packet(packet, link_type, src_ip, dst_ip, src_port, dst_port,
                                  tcp_flags, seq_num, ack_num, payload, payload_len)) {
                continue;
            }

            std::string src_ip_str = ip_to_string(src_ip);
            std::string dst_ip_str = ip_to_string(dst_ip);
            if ((dst_ip_str == url_check_client.host() && dst_port == url_check_client.port()) ||
                (src_ip_str == url_check_client.host() && src_port == url_check_client.port())) {
                continue;
            }

            char conn_key_buf[128];
            std::snprintf(conn_key_buf, sizeof(conn_key_buf), "%s:%u -> %s:%u",
                          src_ip_str.c_str(), src_port,
                          dst_ip_str.c_str(), dst_port);
            std::string conn_key(conn_key_buf);

            std::lock_guard<std::mutex> lock(conn_mutex);
            ConnectionState& conn = connections[conn_key];
            update_tcp_state(conn, tcp_flags, seq_num, ack_num);

            if (payload_len == 0) {
                continue;
            }

            if (!conn.is_tls && payload_len >= 3) {
                uint8_t content_type = payload[0];
                uint16_t version = (payload[1] << 8) | payload[2];
                if ((content_type >= 0x14 && content_type <= 0x17) &&
                    (version >= 0x0300 && version <= 0x0304)) {
                    conn.is_tls = true;
                    log_info("[TLS] tls. conn: " + conn_key);
                }
            }

            if (conn.is_tls) {
                std::string sni = parse_tls_record(payload, payload_len, conn);
                if (!sni.empty()) {
                    submit_detected_url("https://" + sni + "/", conn_key);
                }
            } else {
                std::string detected_url;
                if (parse_http_request(payload, payload_len, conn_key, detected_url)) {
                    if (!detected_url.empty()) {
                        submit_detected_url(detected_url, conn_key);
                    }
                } else if (!parse_http_response(payload, payload_len, conn_key, conn) &&
                           logged_connections.insert(conn_key).second) {
                    // Keep one-time tracking for non-HTTP traffic without noisy output.
                }
            }
        }

        log_info(make_message("[GetData] Total displayed: ", packet_num));
    }

    void submit_detected_url(const std::string& url, const std::string& conn_key) {
        if (url_check_client.isSelfUrl(url)) {
            return;
        }

        {
            std::lock_guard<std::mutex> lock(checked_url_mutex);
            if (!checked_urls.insert(url).second) {
                return;
            }
        }

        url_check_client.submit(url, conn_key);
    }

    void update_tcp_state(ConnectionState& conn,
                          uint8_t tcp_flags,
                          uint32_t seq_num,
                          uint32_t ack_num) {
        (void)tcp_flags_to_string(tcp_flags);
        if ((tcp_flags & TCP_SYN) && !(tcp_flags & TCP_ACK) && conn.tcp_state == 0) {
            conn.tcp_state = 1;
            conn.seq_num = seq_num;
        } else if ((tcp_flags & TCP_SYN) && (tcp_flags & TCP_ACK) && conn.tcp_state == 1) {
            conn.tcp_state = 2;
            conn.ack_num = ack_num;
        } else if ((tcp_flags & TCP_ACK) && conn.tcp_state == 2) {
            conn.tcp_state = 3;
        }
    }

    std::string tcpdump_path;
    DataQueue raw_queue;
    DataQueue packet_queue;
    std::atomic<bool> running{true};
    std::atomic<uint32_t> link_type{0};
    std::atomic<pid_t> tcpdump_pid{-1};
    std::map<std::string, ConnectionState> connections;
    std::mutex conn_mutex;
    UrlCheckClient& url_check_client;
    std::set<std::string> checked_urls;
    std::mutex checked_url_mutex;
};

PcapCaptureAnalyzer::PcapCaptureAnalyzer(UrlCheckClient& url_check_client, std::string tcpdump_path)
    : impl_(std::make_unique<Impl>(url_check_client, std::move(tcpdump_path))) {}

PcapCaptureAnalyzer::~PcapCaptureAnalyzer() = default;

void PcapCaptureAnalyzer::run() {
    impl_->run();
}

void PcapCaptureAnalyzer::stop() {
    impl_->stop();
}
