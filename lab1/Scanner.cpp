#include "Scanner.h"

#include <algorithm>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <sstream>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
typedef SOCKET SocketType;
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int SocketType;
#define INVALID_SOCKET (-1)
#define SOCKET_ERROR (-1)
#endif

namespace {
void closeSocket(SocketType sock) {
#ifdef _WIN32
    closesocket(sock);
#else
    close(sock);
#endif
}

bool parseIpv4(const std::string& ip, in_addr* addr) {
#ifdef _WIN32
    unsigned long value = inet_addr(ip.c_str());
    if (value == INADDR_NONE && ip != "255.255.255.255") {
        return false;
    }
    addr->s_addr = value;
    return true;
#else
    return inet_pton(AF_INET, ip.c_str(), addr) == 1;
#endif
}

bool setNonBlocking(SocketType sock) {
#ifdef _WIN32
    u_long mode = 1;
    return ioctlsocket(sock, FIONBIO, &mode) == 0;
#else
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0) {
        return false;
    }
    return fcntl(sock, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

bool setBlocking(SocketType sock) {
#ifdef _WIN32
    u_long mode = 0;
    return ioctlsocket(sock, FIONBIO, &mode) == 0;
#else
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0) {
        return false;
    }
    return fcntl(sock, F_SETFL, flags & ~O_NONBLOCK) == 0;
#endif
}
}

Scanner::Scanner() : timeoutMs_(500), socketReady_(false) {}

Scanner::~Scanner() {
    cleanupSocket();
}

bool Scanner::initSocket() {
    if (socketReady_) {
        return true;
    }
#ifdef _WIN32
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        return false;
    }
#endif
    socketReady_ = true;
    return true;
}

void Scanner::cleanupSocket() {
    if (!socketReady_) {
        return;
    }
#ifdef _WIN32
    WSACleanup();
#endif
    socketReady_ = false;
}

std::vector<std::string> Scanner::generateIPList(
    const std::string& subnetPrefix,
    int startHost,
    int endHost) const {
    std::vector<std::string> ips;
    for (int i = startHost; i <= endHost; ++i) {
        std::ostringstream oss;
        oss << subnetPrefix << "." << i;
        ips.push_back(oss.str());
    }
    return ips;
}

bool Scanner::connectWithTimeout(const std::string& ip, int port, int timeoutMs) const {
    SocketType sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock == INVALID_SOCKET) {
        return false;
    }

    sockaddr_in addr;
    std::memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<unsigned short>(port));

    if (!parseIpv4(ip, &addr.sin_addr)) {
        closeSocket(sock);
        return false;
    }

    if (!setNonBlocking(sock)) {
        closeSocket(sock);
        return false;
    }

    int ret = connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    if (ret == 0) {
        setBlocking(sock);
        closeSocket(sock);
        return true;
    }

#ifdef _WIN32
    int lastError = WSAGetLastError();
    if (lastError != WSAEWOULDBLOCK && lastError != WSAEINPROGRESS && lastError != WSAEINVAL) {
        closeSocket(sock);
        return false;
    }
#else
    if (errno != EINPROGRESS) {
        closeSocket(sock);
        return false;
    }
#endif

    fd_set writeSet;
    FD_ZERO(&writeSet);
    FD_SET(sock, &writeSet);

    timeval tv;
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;

    ret = select(static_cast<int>(sock + 1), nullptr, &writeSet, nullptr, &tv);
    if (ret <= 0) {
        closeSocket(sock);
        return false;
    }

    int socketError = 0;
    socklen_t len = sizeof(socketError);
    if (getsockopt(sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&socketError), &len) != 0) {
        closeSocket(sock);
        return false;
    }

    closeSocket(sock);
    return socketError == 0;
}

bool Scanner::isHostAlive(const std::string& ip, const std::vector<int>& probePorts) const {
    for (std::size_t i = 0; i < probePorts.size(); ++i) {
        if (connectWithTimeout(ip, probePorts[i], timeoutMs_)) {
            return true;
        }
    }
    return false;
}

std::string Scanner::getHostName(const std::string& ip) const {
    sockaddr_in sa;
    std::memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;

    if (!parseIpv4(ip, &sa.sin_addr)) {
        return "Unknown";
    }

    char host[NI_MAXHOST] = {0};
    int ret = getnameinfo(
        reinterpret_cast<sockaddr*>(&sa),
        sizeof(sa),
        host,
        sizeof(host),
        nullptr,
        0,
        NI_NAMEREQD);

    if (ret != 0) {
        return "Unknown";
    }
    return std::string(host);
}

std::vector<int> Scanner::scanPorts(const std::string& ip, const std::vector<int>& ports) const {
    std::vector<int> openPorts;
    for (std::size_t i = 0; i < ports.size(); ++i) {
        if (connectWithTimeout(ip, ports[i], timeoutMs_)) {
            openPorts.push_back(ports[i]);
        }
    }
    return openPorts;
}

void Scanner::run(const ScanConfig& config) {
    results_.clear();
    timeoutMs_ = config.timeoutMs;

    std::vector<std::string> ipList = generateIPList(config.subnetPrefix, config.ipStart, config.ipEnd);

    for (std::size_t i = 0; i < ipList.size(); ++i) {
        HostInfo host;
        host.ip = ipList[i];
        host.hostname = "Unknown";
        host.alive = false;

        if (!isHostAlive(host.ip, config.portsToScan)) {
            continue;
        }

        host.alive = true;
        host.hostname = getHostName(host.ip);
        host.openPorts = scanPorts(host.ip, config.portsToScan);
        results_.push_back(host);
    }
}

void Scanner::printResults() const {
    if (results_.empty()) {
        std::cout << "\nNo active hosts were found in the specified range." << std::endl;
        return;
    }

    std::cout << "\nScan Results" << std::endl;
    std::cout << std::left
              << std::setw(18) << "IP Address"
              << std::setw(30) << "Host Name"
              << "Open Ports" << std::endl;
    std::cout << std::string(70, '-') << std::endl;

    for (std::size_t i = 0; i < results_.size(); ++i) {
        std::cout << std::left
                  << std::setw(18) << results_[i].ip
                  << std::setw(30) << results_[i].hostname;

        if (results_[i].openPorts.empty()) {
            std::cout << "None";
        } else {
            for (std::size_t j = 0; j < results_[i].openPorts.size(); ++j) {
                std::cout << results_[i].openPorts[j];
                if (j + 1 != results_[i].openPorts.size()) {
                    std::cout << " ";
                }
            }
        }
        std::cout << std::endl;
    }
}
