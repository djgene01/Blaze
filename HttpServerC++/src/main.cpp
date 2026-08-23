// main.cpp — BLAZE command-line host.
//
// Usage:
//   blaze [-p port] [-b bind] [-r web_root] [-t threads] [-v] [--no-spa]
//         [--no-etag] [--no-precompressed] [--no-range] [--log-access]

#include "http_server.hpp"

#include <cstdio>
#include <cstring>
#include <string>

#ifdef _WIN32
#  include <windows.h>
static BOOL WINAPI ctrl_handler(DWORD type) {
    (void)type;
    // The server's wait loop polls `running_`; force an exit is simplest.
    ExitProcess(0);
    return TRUE;
}
#else
#  include <csignal>
static blaze::Server* g_server = nullptr;
static void on_sigint(int) {
    if (g_server) g_server->stop();
}
#endif

int main(int argc, char* argv[]) {
    using namespace blaze;
    ServerConfig cfg;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto next = [&]() -> const char* {
            return (i + 1 < argc) ? argv[++i] : "";
        };
        if (arg == "-p" || arg == "--port")             cfg.port = std::atoi(next());
        else if (arg == "-b" || arg == "--bind")        cfg.bind_address = next();
        else if (arg == "-r" || arg == "--root")        cfg.web_root = next();
        else if (arg == "-t" || arg == "--threads")     cfg.num_threads = std::atoi(next());
        else if (arg == "-v" || arg == "--verbose")     cfg.verbose = true;
        else if (arg == "--no-spa")                     cfg.spa_fallback = false;
        else if (arg == "--no-etag")                    cfg.enable_etag = false;
        else if (arg == "--no-precompressed")           cfg.serve_precompressed = false;
        else if (arg == "--no-range")                   cfg.enable_ranges = false;
        else if (arg == "--no-cache")                   cfg.hot_cache_bytes = 0;
        else if (arg == "--log-access")                 cfg.access_log = true;
        else if (arg == "--serious")                    cfg.hacker_troll = false;
        else if (arg == "--tarpit")                     cfg.tarpit_scanners = true;
        else if (arg == "--signature")                  cfg.server_signature = next();
        else if (arg == "-h" || arg == "--help") {
            std::printf(
                "BLAZE ⚡ — Blazor-optimized HTTP server (C++, zero dependencies)\n\n"
                "Usage: %s [options]\n"
                "  -p, --port <n>              Listen port (default 8080)\n"
                "  -b, --bind <addr>           Bind address (default 0.0.0.0)\n"
                "  -r, --root <path>           Web root directory (default .)\n"
                "  -t, --threads <n>           Worker threads (default: CPU count)\n"
                "  -v, --verbose               Access logging\n"
                "      --no-spa                Disable SPA fallback to index.html\n"
                "      --no-etag               Disable ETag/304 revalidation\n"
                "      --no-precompressed      Disable .br/.gz sibling serving\n"
                "      --no-range              Disable HTTP Range/partial content\n"
                "      --no-cache              Disable hot-file memory cache\n"
                "      --log-access            Common Log Format access logging\n"
                "      --serious               Disable hacker-troll quirks\n"
                "      --tarpit                Slow-drip scanner honeypot connections\n"
                "      --signature <str>       Custom Server header\n"
                "  -h, --help                  Show help\n",
                argv[0]);
            return 0;
        } else {
            std::fprintf(stderr, "unknown arg: %s (see --help)\n", arg.c_str());
            return 1;
        }
    }

    Server server(cfg);

    // Demo WebSocket echo endpoint (RFC 6455).
    server.on_websocket("/ws", [](socket_t sock, const Request&) {
        std::string buf;
        char tmp[4096];
        for (;;) {
            int n = ::recv(sock, tmp, sizeof(tmp), 0);
            if (n <= 0) break;
            buf.append(tmp, static_cast<size_t>(n));
            auto d = ws::decode_frames(buf);
            if (d.frames.empty()) continue;
            buf.erase(0, d.consumed);
            for (auto& f : d.frames) {
                auto send_raw = [&](const std::string& out) -> bool {
                    size_t off = 0;
                    while (off < out.size()) {
                        int w = ::send(sock, out.data() + off,
                                       static_cast<int>(out.size() - off), 0);
                        if (w <= 0) return false;
                        off += static_cast<size_t>(w);
                    }
                    return true;
                };
                if (f.opcode == ws::Frame::Close) {
                    send_raw(ws::encode_frame(ws::Frame::Close, f.payload));
                    close_socket(sock);
                    return;
                }
                if (f.opcode == ws::Frame::Ping) {
                    send_raw(ws::encode_frame(ws::Frame::Pong, f.payload));
                    continue;
                }
                send_raw(ws::encode_frame(f.opcode, f.payload, f.fin)); // echo
            }
        }
        close_socket(sock);
    });

#ifdef _WIN32
    SetConsoleCtrlHandler(ctrl_handler, TRUE);
#else
    g_server = &server;
    std::signal(SIGINT, on_sigint);
    std::signal(SIGTERM, on_sigint);
#endif

    // --- Hacker-quirk defaults ---
    server.add_decoy_header("X-Powered-By", "hopes-and-dreams/2.0");
    server.add_decoy_header("X-Backend-Stack",
        "nginx/1.24.0 (Ubuntu) -> gunicorn/20.1.0 -> PHP/8.3.1 -> CGI/1.1");
    server.on_honeypot([](const Request& req) {
        std::printf("[HONEYPOT] %s probed %s (%s) — marshmallows deployed\n",
                    req.client_ip.c_str(), req.path.c_str(),
                    req.header("user-agent").c_str());
    });

    if (server.start() != 0) return 1;
    server.wait();
    return 0;
}
