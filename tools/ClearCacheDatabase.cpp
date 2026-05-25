#include <cctype>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

namespace {

constexpr const char* DEFAULT_CONFIG_PATH = "../config/config.ini";
constexpr const char* DEFAULT_DATABASE_PATH = "../database/url_database.db";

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

bool parse_database_path(const std::string& text, std::string& database_path) {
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

        if (key == "database_path") {
            std::string value;
            if (!parse_json_string(text, pos, value)) {
                return false;
            }
            if (!value.empty()) {
                database_path = std::move(value);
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

std::string load_database_path(const std::filesystem::path& config_path) {
    std::ifstream input(config_path);
    if (!input) {
        std::cout << "[ClearCacheDB] Config not found, using default database path: "
                  << DEFAULT_DATABASE_PATH << '\n';
        return DEFAULT_DATABASE_PATH;
    }

    std::ostringstream buffer;
    buffer << input.rdbuf();
    std::string database_path = DEFAULT_DATABASE_PATH;
    if (!parse_database_path(buffer.str(), database_path)) {
        std::cout << "[ClearCacheDB] Failed to parse config, using default database path: "
                  << DEFAULT_DATABASE_PATH << '\n';
        return DEFAULT_DATABASE_PATH;
    }
    return database_path;
}

std::filesystem::path resolve_database_path(const std::filesystem::path& config_path,
                                            const std::string& database_path_text) {
    std::filesystem::path database_path(database_path_text);
    if (database_path.is_absolute()) {
        return database_path;
    }

    std::filesystem::path config_dir = config_path.parent_path();
    std::filesystem::path release_root = config_dir.parent_path();
    if (release_root.empty()) {
        release_root = std::filesystem::path("..");
    }

    if (database_path_text.rfind("./", 0) == 0 || database_path_text.rfind(".\\", 0) == 0) {
        return (release_root / database_path.relative_path()).lexically_normal();
    }

    return (release_root / database_path).lexically_normal();
}

bool confirm_clear(const std::filesystem::path& database_path) {
    std::cout << "[ClearCacheDB] Database found: " << database_path.string() << '\n';
    std::cout << "[ClearCacheDB] Clear database cache? Type Y to confirm [N]: ";

    std::string input;
    std::getline(std::cin, input);
    return input == "Y";
}

} // namespace

int main(int argc, char** argv) {
    std::cout << "\n**Clear Cache Database For WebDefenderClient**\n"<<std::endl;

    std::filesystem::path config_path = argc > 1 ? argv[1] : DEFAULT_CONFIG_PATH;
    std::string database_path_text = load_database_path(config_path);
    std::filesystem::path database_path = resolve_database_path(config_path, database_path_text);

    if (!std::filesystem::exists(database_path)) {
        std::cout << "[ClearCacheDB] No database found: " << database_path.string() << '\n';
        return 0;
    }

    if (!std::filesystem::is_regular_file(database_path)) {
        std::cerr << "[ClearCacheDB] Database path is not a regular file: "
                  << database_path.string() << '\n';
        return 1;
    }

    if (!confirm_clear(database_path)) {
        std::cout << "[ClearCacheDB] Cancelled.\n";
        return 0;
    }

    std::error_code ec;
    std::filesystem::remove(database_path, ec);
    if (ec) {
        std::cerr << "[ClearCacheDB] Failed to remove database: " << ec.message() << '\n';
        return 2;
    }

    std::cout << "[ClearCacheDB] Database cache cleared.\n";
    return 0;
}
