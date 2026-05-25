#pragma once

#include <memory>
#include <string>

class UrlCheckClient;

class PcapCaptureAnalyzer {
public:
    explicit PcapCaptureAnalyzer(UrlCheckClient& url_check_client,
                                 std::string tcpdump_path = "tcpdump");
    ~PcapCaptureAnalyzer();

    PcapCaptureAnalyzer(const PcapCaptureAnalyzer&) = delete;
    PcapCaptureAnalyzer& operator=(const PcapCaptureAnalyzer&) = delete;

    void run();
    void stop();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
