// HttpServer.cpp
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "Ws2_32.lib")

// defaults
int g_port = 8080;
std::string g_root = ".";      // serve files from here
bool g_verbose = false;

void print_usage(const char* exe) {
    std::cout
        << "Usage: " << exe << " [options]\n"
        << "Options:\n"
        << "  -p, --port <n>       Listen port (default " << g_port << ")\n"
        << "  -r, --root <path>    Web root directory (default current dir)\n"
        << "  -v, --verbose        Enable verbose logging\n"
        << "  -h, --help           Show this help\n";
}

void parse_args(int argc, char* argv[]) {
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if ((arg == "-p" || arg == "--port") && i + 1 < argc) {
            g_port = std::stoi(argv[++i]);
        }
        else if ((arg == "-r" || arg == "--root") && i + 1 < argc) {
            g_root = argv[++i];
        }
        else if (arg == "-v" || arg == "--verbose") {
            g_verbose = true;
        }
        else if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            exit(0);
        }
        else {
            std::cerr << "Unknown arg: " << arg << "\n";
            print_usage(argv[0]);
            exit(1);
        }
    }
}

std::string load_file(const std::string& path) {
    std::ifstream in{ path, std::ios::in | std::ios::binary };
    if (!in) {
        if (g_verbose) std::cerr << "Failed to open: " << path << "\n";
        return {};
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

void handle_client(SOCKET clientSock) {
    char buffer[4096];
    int n = recv(clientSock, buffer, sizeof(buffer) - 1, 0);
    if (n <= 0) { closesocket(clientSock); return; }
    buffer[n] = '\0';
    if (g_verbose) {
        std::cout << "----------\nRequest:\n" << buffer << "\n";
    }

    // very naive GET parser:
    std::istringstream req(buffer);
    std::string method, uri;
    req >> method >> uri;
    if (method != "GET") {
        closesocket(clientSock);
        return;
    }
    // map "/" to "/index.html"
    if (uri == "/") uri = "/index.html";

    std::string fullPath = g_root + uri;
    std::string content = load_file(fullPath);
    std::string status = content.empty() ? "404 Not Found" : "200 OK";
    if (g_verbose) {
        std::cout << "Serving " << fullPath
            << " -> " << status << "\n";
    }

    std::ostringstream resp;
    resp
        << "HTTP/1.1 " << status << "\r\n"
        << "Content-Type: text/html; charset=UTF-8\r\n"
        << "Content-Length: " << content.size() << "\r\n"
        << "Connection: close\r\n\r\n"
        << content;

    std::string response = resp.str();
    send(clientSock, response.c_str(), static_cast<int>(response.size()), 0);
    closesocket(clientSock);
}

int main(int argc, char* argv[]) {
    parse_args(argc, argv);

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::cerr << "WSAStartup failed\n";
        return 1;
    }

    SOCKET serverSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (serverSock == INVALID_SOCKET) {
        std::cerr << "socket() failed: " << WSAGetLastError() << "\n";
        WSACleanup();
        return 1;
    }

    // reuse address
    char opt = 1;
    setsockopt(serverSock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(g_port);

    if (bind(serverSock, (sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) {
        std::cerr << "bind() failed: " << WSAGetLastError() << "\n";
        closesocket(serverSock); WSACleanup(); return 1;
    }
    if (listen(serverSock, SOMAXCONN) == SOCKET_ERROR) {
        std::cerr << "listen() failed: " << WSAGetLastError() << "\n";
        closesocket(serverSock); WSACleanup(); return 1;
    }

    std::cout << "Serving from “" << g_root << "” on http://localhost:" << g_port
        << (g_verbose ? " [verbose]\n" : "\n");

    while (true) {
        sockaddr_in clientAddr;
        int clientLen = sizeof(clientAddr);
        SOCKET clientSock = accept(serverSock, (sockaddr*)&clientAddr, &clientLen);
        if (clientSock == INVALID_SOCKET) {
            std::cerr << "accept() failed: " << WSAGetLastError() << "\n";
            continue;
        }
        std::thread(handle_client, clientSock).detach();
    }

    closesocket(serverSock);
    WSACleanup();
    return 0;
}
