#pragma once

#include <cstdint>
#include <string>
#include <vector>

struct AppConfig {
    std::string tcpdump_path = "./tcpdump/tcpdump";
    std::string host = "192.168.43.220";
    uint16_t port = 5000;
    std::string api_path = "/api/url/check";
    std::string database_path = "./database/url_database.db";
    int cache_retention_days = 30;
    bool block_warn = false;
    std::string hosts_path = "/system/etc/hosts";
    std::vector<std::string> default_block_domains = {
        
    };
};

AppConfig load_config(const std::string& config_path = "./config/config.ini");
