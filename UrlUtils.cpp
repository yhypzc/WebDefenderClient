#include "UrlUtils.h"

#include <algorithm>
#include <cctype>
#include <sstream>

std::string to_lower_ascii(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return value;
}

std::string normalize_domain(std::string domain) {
    domain = to_lower_ascii(std::move(domain));

    while (!domain.empty() && domain.back() == '.') {
        domain.pop_back();
    }

    size_t at = domain.rfind('@');
    if (at != std::string::npos) {
        domain = domain.substr(at + 1);
    }

    if (!domain.empty() && domain.front() == '[') {
        size_t end = domain.find(']');
        if (end != std::string::npos) {
            return domain.substr(1, end - 1);
        }
    }

    size_t colon = domain.find(':');
    if (colon != std::string::npos && domain.find(':', colon + 1) == std::string::npos) {
        domain = domain.substr(0, colon);
    }

    return domain;
}

std::string extract_domain_from_url(const std::string& url) {
    std::string value = url;
    size_t scheme = value.find("://");
    if (scheme != std::string::npos) {
        value = value.substr(scheme + 3);
    }

    size_t slash = value.find('/');
    if (slash != std::string::npos) {
        value = value.substr(0, slash);
    }

    size_t question = value.find('?');
    if (question != std::string::npos) {
        value = value.substr(0, question);
    }

    return normalize_domain(value);
}

bool is_ip_address(const std::string& value) {
    std::string normalized = normalize_domain(value);
    if (normalized.empty()) {
        return false;
    }

    bool has_dot = false;
    for (char ch : normalized) {
        if (ch == '.') {
            has_dot = true;
            continue;
        }
        if (!std::isdigit(static_cast<unsigned char>(ch))) {
            return false;
        }
    }
    if (!has_dot) {
        return false;
    }

    std::istringstream iss(normalized);
    std::string part;
    int count = 0;
    while (std::getline(iss, part, '.')) {
        if (part.empty() || part.size() > 3) {
            return false;
        }
        int octet = std::stoi(part);
        if (octet < 0 || octet > 255) {
            return false;
        }
        ++count;
    }
    return count == 4;
}

std::vector<std::string> domain_match_candidates(const std::string& domain) {
    std::vector<std::string> candidates;
    std::string normalized = normalize_domain(domain);
    if (normalized.empty()) {
        return candidates;
    }

    candidates.push_back(normalized);
    for (size_t pos = normalized.find('.'); pos != std::string::npos; pos = normalized.find('.', pos + 1)) {
        std::string suffix = normalized.substr(pos + 1);
        if (!suffix.empty()) {
            candidates.push_back(suffix);
        }
    }

    return candidates;
}
