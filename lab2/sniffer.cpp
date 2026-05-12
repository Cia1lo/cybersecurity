#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "Ws2_32.lib")
typedef int socklen_t;
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#define BUFFER_SIZE 65536

#ifdef _WIN32
struct IpHeader {
    unsigned char h_len : 4;
    unsigned char version : 4;
    unsigned char tos;
    unsigned short total_len;
    unsigned short ident;
    unsigned short frag_and_flags;
    unsigned char ttl;
    unsigned char proto;
    unsigned short checksum;
    unsigned int source_ip;
    unsigned int dest_ip;
};

struct TcpHeader {
    unsigned short source_port;
    unsigned short dest_port;
    unsigned int seq_num;
    unsigned int ack_num;
    unsigned char reserved : 4;
    unsigned char data_offset : 4;
    unsigned char flags;
    unsigned short window;
    unsigned short checksum;
    unsigned short urgent_pointer;
};

struct UdpHeader {
    unsigned short source_port;
    unsigned short dest_port;
    unsigned short len;
    unsigned short checksum;
};

struct IcmpHeader {
    unsigned char type;
    unsigned char code;
    unsigned short checksum;
    unsigned short id;
    unsigned short seq;
};
#endif

static void print_hex_ascii_line(const unsigned char* data, int len, int offset) {
    std::printf("%04x  ", offset);
    for (int i = 0; i < 16; ++i) {
        if (i < len) {
            std::printf("%02x ", data[i]);
        } else {
            std::printf("   ");
        }
        if (i == 7) {
            std::printf(" ");
        }
    }

    std::printf(" ");
    for (int i = 0; i < len; ++i) {
        unsigned char c = data[i];
        std::printf("%c", (c >= 32 && c <= 126) ? c : '.');
    }
    std::printf("\n");
}

static void dump_payload(const unsigned char* data, int size) {
    for (int i = 0; i < size; i += 16) {
        int line_len = (size - i >= 16) ? 16 : (size - i);
        print_hex_ascii_line(data + i, line_len, i);
    }
}

static const char* protocol_name(unsigned char proto) {
    switch (proto) {
        case IPPROTO_TCP:
            return "TCP";
        case IPPROTO_UDP:
            return "UDP";
        case IPPROTO_ICMP:
            return "ICMP";
        default:
            return "OTHER";
    }
}

static void parse_packet(const unsigned char* buffer, int size) {
    if (size <= 0) {
        return;
    }

    const IpHeader* iphdr = reinterpret_cast<const IpHeader*>(buffer);
    int ip_header_len = static_cast<int>(iphdr->h_len) * 4;
    if (ip_header_len < 20 || size < ip_header_len) {
        return;
    }

    in_addr src_addr{};
    in_addr dst_addr{};
    src_addr.s_addr = iphdr->source_ip;
    dst_addr.s_addr = iphdr->dest_ip;

    std::time_t now = std::time(nullptr);
    char time_buf[64] = {0};
#ifdef _WIN32
    ctime_s(time_buf, sizeof(time_buf), &now);
#else
    std::strftime(time_buf, sizeof(time_buf), "%c", std::localtime(&now));
#endif

    size_t time_len = std::strlen(time_buf);
    if (time_len > 0 && time_buf[time_len - 1] == '\n') {
        time_buf[time_len - 1] = '\0';
    }

    std::printf("============================================================\n");
    std::printf("Capture Time : %s\n", time_buf);
    std::printf("IP Version   : %u\n", static_cast<unsigned>(iphdr->version));
    std::printf("Header Length: %d bytes\n", ip_header_len);
    std::printf("Total Length : %u bytes\n", ntohs(iphdr->total_len));
    std::printf("TTL          : %u\n", static_cast<unsigned>(iphdr->ttl));
    std::printf("Protocol     : %s (%u)\n", protocol_name(iphdr->proto), static_cast<unsigned>(iphdr->proto));
    std::printf("Source IP    : %s\n", inet_ntoa(src_addr));
    std::printf("Destination  : %s\n", inet_ntoa(dst_addr));

    const unsigned char* transport = buffer + ip_header_len;
    int transport_size = size - ip_header_len;

    if (iphdr->proto == IPPROTO_TCP && transport_size >= static_cast<int>(sizeof(TcpHeader))) {
        const TcpHeader* tcph = reinterpret_cast<const TcpHeader*>(transport);
        int tcp_header_len = static_cast<int>(tcph->data_offset) * 4;
        if (tcp_header_len < 20 || transport_size < tcp_header_len) {
            return;
        }

        std::printf("Source Port  : %u\n", ntohs(tcph->source_port));
        std::printf("Dest Port    : %u\n", ntohs(tcph->dest_port));
        std::printf("Seq Number   : %u\n", ntohl(tcph->seq_num));
        std::printf("Ack Number   : %u\n", ntohl(tcph->ack_num));
        std::printf("TCP Header   : %d bytes\n", tcp_header_len);
        std::printf("Flags        : 0x%02x\n", static_cast<unsigned>(tcph->flags));

        const unsigned char* payload = transport + tcp_header_len;
        int payload_size = transport_size - tcp_header_len;
        if (payload_size > 0) {
            std::printf("Payload (%d bytes):\n", payload_size);
            dump_payload(payload, payload_size > 128 ? 128 : payload_size);
        }
    } else if (iphdr->proto == IPPROTO_UDP && transport_size >= static_cast<int>(sizeof(UdpHeader))) {
        const UdpHeader* udph = reinterpret_cast<const UdpHeader*>(transport);
        std::printf("Source Port  : %u\n", ntohs(udph->source_port));
        std::printf("Dest Port    : %u\n", ntohs(udph->dest_port));
        std::printf("UDP Length   : %u\n", ntohs(udph->len));

        const unsigned char* payload = transport + sizeof(UdpHeader);
        int payload_size = transport_size - static_cast<int>(sizeof(UdpHeader));
        if (payload_size > 0) {
            std::printf("Payload (%d bytes):\n", payload_size);
            dump_payload(payload, payload_size > 128 ? 128 : payload_size);
        }
    } else if (iphdr->proto == IPPROTO_ICMP && transport_size >= static_cast<int>(sizeof(IcmpHeader))) {
        const IcmpHeader* icmph = reinterpret_cast<const IcmpHeader*>(transport);
        std::printf("ICMP Type    : %u\n", static_cast<unsigned>(icmph->type));
        std::printf("ICMP Code    : %u\n", static_cast<unsigned>(icmph->code));
    } else {
        std::printf("Unsupported or short transport-layer packet.\n");
    }
}

static void print_usage(const char* prog) {
    std::printf("Usage:\n");
#ifdef _WIN32
    std::printf("  %s <local_ipv4>\n", prog);
    std::printf("Example:\n");
    std::printf("  %s 192.168.1.10\n", prog);
#else
    std::printf("  sudo %s\n", prog);
#endif
}

int main(int argc, char* argv[]) {
#ifdef _WIN32
    if (argc != 2) {
        print_usage(argv[0]);
        return 1;
    }

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::fprintf(stderr, "WSAStartup failed.\n");
        return 1;
    }

    SOCKET sniffer = socket(AF_INET, SOCK_RAW, IPPROTO_IP);
    if (sniffer == INVALID_SOCKET) {
        std::fprintf(stderr, "socket() failed, run as Administrator.\n");
        WSACleanup();
        return 1;
    }

    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_port = 0;
    local.sin_addr.s_addr = inet_addr(argv[1]);
    if (local.sin_addr.s_addr == INADDR_NONE) {
        std::fprintf(stderr, "Invalid local IPv4 address.\n");
        closesocket(sniffer);
        WSACleanup();
        return 1;
    }

    if (bind(sniffer, reinterpret_cast<sockaddr*>(&local), sizeof(local)) == SOCKET_ERROR) {
        std::fprintf(stderr, "bind() failed.\n");
        closesocket(sniffer);
        WSACleanup();
        return 1;
    }

    DWORD flag = 1;
    DWORD in_len = 0;
    if (WSAIoctl(sniffer, SIO_RCVALL, &flag, sizeof(flag), 0, 0, &in_len, 0, 0) == SOCKET_ERROR) {
        std::fprintf(stderr, "WSAIoctl(SIO_RCVALL) failed.\n");
        closesocket(sniffer);
        WSACleanup();
        return 1;
    }
#else
    if (argc != 1) {
        print_usage(argv[0]);
        return 1;
    }

    int sniffer = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (sniffer < 0) {
        std::perror("socket() failed, run with sudo/root");
        return 1;
    }
#endif

    unsigned char buffer[BUFFER_SIZE];
    std::printf("Sniffer started. Press Ctrl+C to stop.\n");

    while (true) {
        sockaddr_in src_addr{};
        socklen_t src_len = sizeof(src_addr);
#ifdef _WIN32
        int bytes = recvfrom(sniffer, reinterpret_cast<char*>(buffer), BUFFER_SIZE, 0,
                             reinterpret_cast<sockaddr*>(&src_addr), &src_len);
        if (bytes == SOCKET_ERROR) {
            std::fprintf(stderr, "recvfrom() failed.\n");
            break;
        }
#else
        int bytes = recvfrom(sniffer, buffer, BUFFER_SIZE, 0,
                             reinterpret_cast<sockaddr*>(&src_addr), &src_len);
        if (bytes < 0) {
            std::perror("recvfrom() failed");
            break;
        }
#endif
        parse_packet(buffer, bytes);
    }

#ifdef _WIN32
    closesocket(sniffer);
    WSACleanup();
#else
    close(sniffer);
#endif
    return 0;
}
