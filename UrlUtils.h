#pragma once

#include <string>
#include <vector>

std::string to_lower_ascii(std::string value);
std::string normalize_domain(std::string domain);
std::string extract_domain_from_url(const std::string& url);
bool is_ip_address(const std::string& value);
std::vector<std::string> domain_match_candidates(const std::string& domain);
