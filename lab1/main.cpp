#include "Scanner.h"

#include <iostream>
#include <vector>

int main() {
    Scanner scanner;
    if (!scanner.initSocket()) {
        std::cout << "Socket initialization failed." << std::endl;
        return 1;
    }

    ScanConfig config;
    std::cout << "Input subnet prefix (example: 192.168.1): ";
    std::cin >> config.subnetPrefix;

    std::cout << "Input start host number: ";
    std::cin >> config.ipStart;

    std::cout << "Input end host number: ";
    std::cin >> config.ipEnd;

    config.timeoutMs = 500;
    config.portsToScan = {21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 3306, 3389};

    std::cout << "\nScanning, please wait..." << std::endl;
    scanner.run(config);
    scanner.printResults();

    scanner.cleanupSocket();
    return 0;
}
