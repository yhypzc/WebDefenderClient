#include "Config.h"
#include "Logger.h"

#include <cctype>
#include <cstdint>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace {

void skip_ws(const std::string& text, size_t& pos) {
    while (pos < text.size() && std::isspace(static_cast<unsigned char>(text[pos]))) {
        ++pos;
    }
}

bool parse_json_string(const std::string& text, size_t& pos, std::string& out) {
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

bool parse_json_uint16(const std::string& text, size_t& pos, uint16_t& out) {
    skip_ws(text, pos);
    size_t start = pos;
    while (pos < text.size() && std::isdigit(static_cast<unsigned char>(text[pos]))) {
        ++pos;
    }
    if (start == pos) {
        return false;
    }

    unsigned long value = 0;
    try {
        value = std::stoul(text.substr(start, pos - start));
    } catch (...) {
        return false;
    }

    if (value > std::numeric_limits<uint16_t>::max()) {
        return false;
    }

    out = static_cast<uint16_t>(value);
    return true;
}

bool parse_json_int(const std::string& text, size_t& pos, int& out) {
    skip_ws(text, pos);
    size_t start = pos;
    if (pos < text.size() && text[pos] == '-') {
        ++pos;
    }
    while (pos < text.size() && std::isdigit(static_cast<unsigned char>(text[pos]))) {
        ++pos;
    }
    if (start == pos) {
        return false;
    }

    try {
        out = std::stoi(text.substr(start, pos - start));
        return true;
    } catch (...) {
        return false;
    }
}

bool parse_json_bool(const std::string& text, size_t& pos, bool& out) {
    skip_ws(text, pos);
    if (text.compare(pos, 4, "true") == 0) {
        pos += 4;
        out = true;
        return true;
    }
    if (text.compare(pos, 5, "false") == 0) {
        pos += 5;
        out = false;
        return true;
    }
    return false;
}

bool parse_json_string_array(const std::string& text, size_t& pos, std::vector<std::string>& out) {
    skip_ws(text, pos);
    if (pos >= text.size() || text[pos] != '[') {
        return false;
    }
    ++pos;

    std::vector<std::string> values;
    while (true) {
        skip_ws(text, pos);
        if (pos < text.size() && text[pos] == ']') {
            ++pos;
            out = std::move(values);
            return true;
        }

        std::string value;
        if (!parse_json_string(text, pos, value)) {
            return false;
        }
        if (!value.empty()) {
            values.push_back(std::move(value));
        }

        skip_ws(text, pos);
        if (pos < text.size() && text[pos] == ',') {
            ++pos;
            continue;
        }
        if (pos < text.size() && text[pos] == ']') {
            ++pos;
            out = std::move(values);
            return true;
        }
        return false;
    }
}

void skip_json_value(const std::string& text, size_t& pos) {
    skip_ws(text, pos);
    if (pos >= text.size()) {
        return;
    }

    if (text[pos] == '"') {
        std::string ignored;
        parse_json_string(text, pos, ignored);
        return;
    }

    if (text[pos] == '[') {
        int depth = 0;
        bool in_string = false;
        bool escaped = false;
        while (pos < text.size()) {
            char ch = text[pos++];
            if (in_string) {
                if (escaped) {
                    escaped = false;
                } else if (ch == '\\') {
                    escaped = true;
                } else if (ch == '"') {
                    in_string = false;
                }
                continue;
            }

            if (ch == '"') {
                in_string = true;
            } else if (ch == '[') {
                ++depth;
            } else if (ch == ']') {
                --depth;
                if (depth <= 0) {
                    return;
                }
            }
        }
        return;
    }

    while (pos < text.size() && text[pos] != ',' && text[pos] != '}') {
        ++pos;
    }
}

bool parse_json_object(const std::string& text, AppConfig& config) {
    size_t pos = 0;
    skip_ws(text, pos);
    if (pos >= text.size() || text[pos] != '{') {
        return false;
    }
    ++pos;

    while (true) {
        skip_ws(text, pos);
        if (pos < text.size() && text[pos] == '}') {
            return true;
        }

        std::string key;
        if (!parse_json_string(text, pos, key)) {
            return false;
        }

        skip_ws(text, pos);
        if (pos >= text.size() || text[pos] != ':') {
            return false;
        }
        ++pos;

        if (key == "tcpdump_path") {
            std::string value;
            if (!parse_json_string(text, pos, value)) {
                return false;
            }
            if (!value.empty()) {
                config.tcpdump_path = std::move(value);
            }
        } else if (key == "host") {
            std::string value;
            if (!parse_json_string(text, pos, value)) {
                return false;
            }
            if (!value.empty()) {
                config.host = std::move(value);
            }
        } else if (key == "port") {
            uint16_t value = 0;
            if (!parse_json_uint16(text, pos, value)) {
                return false;
            }
            config.port = value;
        } else if (key == "api_path") {
            std::string value;
            if (!parse_json_string(text, pos, value)) {
                return false;
            }
            if (!value.empty()) {
                config.api_path = std::move(value);
            }
        } else if (key == "database_path") {
            std::string value;
            if (!parse_json_string(text, pos, value)) {
                return false;
            }
            if (!value.empty()) {
                config.database_path = std::move(value);
            }
        } else if (key == "cache_retention_days") {
            int value = 0;
            if (!parse_json_int(text, pos, value)) {
                return false;
            }
            if (value > 0) {
                config.cache_retention_days = value;
            }
        } else if (key == "block_warn") {
            bool value = false;
            if (!parse_json_bool(text, pos, value)) {
                return false;
            }
            config.block_warn = value;
        } else if (key == "hosts_path") {
            std::string value;
            if (!parse_json_string(text, pos, value)) {
                return false;
            }
            if (!value.empty()) {
                config.hosts_path = std::move(value);
            }
        } else if (key == "default_block_domains") {
            std::vector<std::string> value;
            if (!parse_json_string_array(text, pos, value)) {
                return false;
            }
            if (!value.empty()) {
                config.default_block_domains = std::move(value);
            }
        } else {
            skip_json_value(text, pos);
        }

        skip_ws(text, pos);
        if (pos < text.size() && text[pos] == ',') {
            ++pos;
            continue;
        }
        if (pos < text.size() && text[pos] == '}') {
            return true;
        }
        return false;
    }
}

} // namespace

AppConfig load_config(const std::string& config_path) {
    AppConfig config;

    std::ifstream input(config_path);
    if (!input) {
        log_info("[Config] Config file not found, using defaults: " + config_path);
        return config;
    }

    std::ostringstream buffer;
    buffer << input.rdbuf();
    std::string text = buffer.str();
    if (!parse_json_object(text, config)) {
        log_error("[Config] Failed to parse config file, using defaults: " + config_path);
        return AppConfig{};
    }

    log_info("[Config] Loaded config: " + config_path);
    return config;
}
