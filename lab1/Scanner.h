#ifndef SCANNER_H
#define SCANNER_H

#include <string>
#include <vector>

struct HostInfo {
    std::string ip;
    std::string hostname;
    std::vector<int> openPorts;
    bool alive;
};

struct ScanConfig {
    std::string subnetPrefix;
    int ipStart;
    int ipEnd;
    std::vector<int> portsToScan;
    int timeoutMs;
};

class Scanner {
public:
    Scanner();
    ~Scanner();

    bool initSocket();
    void cleanupSocket();

    std::vector<std::string> generateIPList(
        const std::string& subnetPrefix,
        int startHost,
        int endHost) const;

    bool isHostAlive(const std::string& ip, const std::vector<int>& probePorts) const;
    std::string getHostName(const std::string& ip) const;
    std::vector<int> scanPorts(const std::string& ip, const std::vector<int>& ports) const;

    void run(const ScanConfig& config);
    void printResults() const;

private:
    bool connectWithTimeout(const std::string& ip, int port, int timeoutMs) const;

private:
    std::vector<HostInfo> results_;
    int timeoutMs_;
    bool socketReady_;
};

#endif
