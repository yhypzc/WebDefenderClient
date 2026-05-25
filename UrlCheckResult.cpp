#include "UrlCheckResult.h"

#include "UrlUtils.h"

#include <chrono>
#include <cctype>
#include <optional>
#include <string>

namespace {

int64_t now_seconds() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

void skip_ws(const std::string& text, size_t& pos) {
    while (pos < text.size() && std::isspace(static_cast<unsigned char>(text[pos]))) {
        ++pos;
    }
}

bool parse_json_string_at(const std::string& text, size_t& pos, std::string& out) {
    skip_ws(text, pos);
    if (pos >= text.size() || text[pos] != '"') {
        return false;
    }
    ++pos;

    std::string value;
    while (pos < text.size()) {
        char ch = text[pos++];
        if (ch == '"') {
            out = std::move(value);
            return true;
        }
        if (ch != '\\') {
            value.push_back(ch);
            continue;
        }
        if (pos >= text.size()) {
            return false;
        }
        char escaped = text[pos++];
        switch (escaped) {
            case '"':
            case '\\':
            case '/':
                value.push_back(escaped);
                break;
            case 'b':
                value.push_back('\b');
                break;
            case 'f':
                value.push_back('\f');
                break;
            case 'n':
                value.push_back('\n');
                break;
            case 'r':
                value.push_back('\r');
                break;
            case 't':
                value.push_back('\t');
                break;
            default:
                return false;
        }
    }
    return false;
}

std::optional<std::string> find_json_string_field(const std::string& text, const std::string& key) {
    std::string pattern = "\"" + key + "\"";
    size_t key_pos = text.find(pattern);
    if (key_pos == std::string::npos) {
        return std::nullopt;
    }

    size_t colon = text.find(':', key_pos + pattern.size());
    if (colon == std::string::npos) {
        return std::nullopt;
    }

    size_t value_pos = colon + 1;
    std::string value;
    if (!parse_json_string_at(text, value_pos, value)) {
        return std::nullopt;
    }
    return value;
}

std::optional<int> find_json_int_field(const std::string& text, const std::string& key) {
    std::string pattern = "\"" + key + "\"";
    size_t key_pos = text.find(pattern);
    if (key_pos == std::string::npos) {
        return std::nullopt;
    }

    size_t colon = text.find(':', key_pos + pattern.size());
    if (colon == std::string::npos) {
        return std::nullopt;
    }

    size_t pos = colon + 1;
    skip_ws(text, pos);
    size_t start = pos;
    if (pos < text.size() && text[pos] == '-') {
        ++pos;
    }
    while (pos < text.size() && std::isdigit(static_cast<unsigned char>(text[pos]))) {
        ++pos;
    }
    if (start == pos) {
        return std::nullopt;
    }

    try {
        return std::stoi(text.substr(start, pos - start));
    } catch (...) {
        return std::nullopt;
    }
}

bool find_json_bool_field(const std::string& text, const std::string& key) {
    std::string pattern = "\"" + key + "\"";
    size_t key_pos = text.find(pattern);
    if (key_pos == std::string::npos) {
        return false;
    }

    size_t colon = text.find(':', key_pos + pattern.size());
    if (colon == std::string::npos) {
        return false;
    }

    size_t pos = colon + 1;
    skip_ws(text, pos);
    return text.compare(pos, 4, "true") == 0;
}

std::string find_first_reason(const std::string& text) {
    std::string pattern = "\"reasons\"";
    size_t key_pos = text.find(pattern);
    if (key_pos == std::string::npos) {
        return {};
    }

    size_t array_pos = text.find('[', key_pos + pattern.size());
    if (array_pos == std::string::npos) {
        return {};
    }

    size_t pos = array_pos + 1;
    std::string reason;
    if (parse_json_string_at(text, pos, reason)) {
        return reason;
    }
    return {};
}

} // namespace

void UrlCheckResultQueue::push(UrlCheckResult result) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (done_) {
            return;
        }
        queue_.push(std::move(result));
    }
    cv_.notify_one();
}

bool UrlCheckResultQueue::pop(UrlCheckResult& result) {
    std::unique_lock<std::mutex> lock(mutex_);
    cv_.wait(lock, [this] {
        return done_ || !queue_.empty();
    });

    if (queue_.empty()) {
        return false;
    }

    result = std::move(queue_.front());
    queue_.pop();
    return true;
}

void UrlCheckResultQueue::set_done() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        done_ = true;
    }
    cv_.notify_all();
}

std::optional<UrlCheckResult> parse_url_check_response(const std::string& request_url,
                                                       const std::string& response_body) {
    if (!find_json_bool_field(response_body, "success")) {
        return std::nullopt;
    }

    UrlCheckResult result;
    result.success = true;
    result.request_url = request_url;
    result.response_url = find_json_string_field(response_body, "url").value_or(request_url);
    result.domain = extract_domain_from_url(result.response_url);
    result.verdict = find_json_string_field(response_body, "verdict").value_or("safe");
    result.confidence = find_json_int_field(response_body, "confidence").value_or(0);
    result.score = find_json_int_field(response_body, "score").value_or(0);
    result.reason = find_first_reason(response_body);
    result.expires_at_text = find_json_string_field(response_body, "expiresAt").value_or("");
    result.checked_at = now_seconds();
    result.expires_at = 0;
    result.verdict = to_lower_ascii(result.verdict);
    return result;
}
