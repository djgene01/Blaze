// http_server.hpp — single-header HTTP/1.1 server module for Windows & POSIX.
// Optimized for serving Blazor (WebAssembly) applications.
//
// Design goals
//   * Zero dependencies: Winsock2 on Windows, BSD sockets elsewhere.
//   * Fixed thread pool with a shared accept queue — no unbounded threads.
//   * Keep-alive by default, robust incremental request parsing per connection.
//   * Streaming file sends (TransmitFile on Windows) — no whole-file buffering.
//   * Blazor-aware defaults: correct WASM MIME types, immutable caching for
//     /_framework/*, strong ETags + 304 support, automatic .br/.gz
//     precompressed serving (matching `dotnet publish` output), and SPA
//     fallback routing so client-side routes deep-load correctly.
//
// Quick start:
//   #define HTTP_SERVER_IMPLEMENTATION   // in exactly one .cpp
//   #include "http_server.hpp"
//
//   int main() {
//       using namespace blaze;
//       ServerConfig cfg;
//       cfg.port = 8080;
//       cfg.web_root = "./wwwroot";
//       Server server(cfg);
//       server.router().get("/api/hello", [](const Request& req, Response& res) {
//           res.set_content("application/json", R"({"hello":"world"})");
//       });
//       return server.run();   // blocks; Ctrl+C shuts down cleanly
//   }

#pragma once

#include <algorithm>
#include <atomic>
#include <cctype>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <windows.h>
#  include <io.h>
#else
#  include <arpa/inet.h>
#  include <cerrno>
#  include <csignal>
#  include <fcntl.h>
#  include <netinet/in.h>
#  include <netinet/tcp.h>
#  include <sys/socket.h>
#  include <sys/stat.h>
#  include <sys/types.h>
#  include <unistd.h>
#endif

namespace blaze {

// ---------------------------------------------------------------------------
// Platform shims
// ---------------------------------------------------------------------------

using socket_t =
#ifdef _WIN32
    SOCKET;
#else
    int;
#endif

#ifdef _WIN32
constexpr socket_t kInvalidSocket = INVALID_SOCKET;
#else
constexpr socket_t kInvalidSocket = -1;
#endif

inline bool socket_valid(socket_t s) { return s != kInvalidSocket; }
inline void close_socket(socket_t s) {
#ifdef _WIN32
    closesocket(s);
#else
    ::close(s);
#endif
}

struct FileHandle {
#ifdef _WIN32
    HANDLE handle = INVALID_HANDLE_VALUE;
#else
    int fd = -1;
#endif
    bool valid() const {
#ifdef _WIN32
        return handle != INVALID_HANDLE_VALUE;
#else
        return fd >= 0;
#endif
    }
    void close() {
#ifdef _WIN32
        if (handle != INVALID_HANDLE_VALUE) { CloseHandle(handle); handle = INVALID_HANDLE_VALUE; }
#else
        if (fd >= 0) { ::close(fd); fd = -1; }
#endif
    }
};

// Cross-platform file stat: size + mtime (seconds precision) + directory flag.
struct FileInfo {
    uint64_t size = 0;
    int64_t  mtime = 0;   // seconds since epoch
    bool     is_dir = false;
    bool     ok = false;
};

inline FileInfo stat_file(const std::string& path) {
    FileInfo fi;
#ifdef _WIN32
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (!GetFileAttributesExA(path.c_str(), GetFileExInfoStandard, &fad)) return fi;
    LARGE_INTEGER li;
    li.HighPart = fad.nFileSizeHigh;
    li.LowPart = fad.nFileSizeLow;
    fi.size = static_cast<uint64_t>(li.QuadPart);
    FILETIME ft = fad.ftLastWriteTime;
    ULARGE_INTEGER uli;
    uli.HighPart = ft.dwHighDateTime;
    uli.LowPart = ft.dwLowDateTime;
    // Convert Windows FILETIME (100ns since 1601) to Unix seconds.
    fi.mtime = static_cast<int64_t>(uli.QuadPart / 10000000ULL - 11644473600ULL);
    fi.is_dir = (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    fi.ok = true;
#else
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0) return fi;
    fi.size = static_cast<uint64_t>(st.st_size);
    fi.mtime = static_cast<int64_t>(st.st_mtime);
    fi.is_dir = S_ISDIR(st.st_mode);
    fi.ok = true;
#endif
    return fi;
}

inline FileHandle open_file_read(const std::string& path) {
    FileHandle fh;
#ifdef _WIN32
    fh.handle = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
#else
    fh.fd = ::open(path.c_str(), O_RDONLY);
#endif
    return fh;
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

struct ServerConfig {
    int         port            = 8080;
    std::string bind_address    = "0.0.0.0";  // "127.0.0.1" keeps it local
    std::string web_root        = ".";        // static file root
    int         num_threads     = 0;          // 0 = hardware_concurrency()
    bool        verbose         = false;

    // Connection behavior
    size_t      max_request_bytes = 64 * 1024;      // request-line+headers guard
    size_t      max_body_bytes    = 64 * 1024 * 1024; // upload cap
    int         max_keepalive_requests = 10000;
    int         keepalive_timeout_ms   = 65000;     // > browser idle (60s)
    int         linger_timeout_ms = 2000;

    // Static-file behavior
    std::string index_document   = "index.html";
    bool        spa_fallback        = true;  // unknown non-file GET -> index.html
    bool        enable_etag         = true;
    bool        serve_precompressed = true;  // .br/.gz sibling files
    size_t      min_compress_size   = 860;   // don't negotiate below this size
    bool        enable_ranges       = true;  // HTTP Range / partial content
    size_t      hot_cache_bytes     = 64ull * 1024 * 1024; // LRU file cache (0=off)
    bool        access_log          = false; // Common Log Format to stdout
    bool        security_headers    = true;  // X-Content-Type-Options etc.

    // --- Hacker-quirk module (the fun part) ---
    // Server header reported to the world. Be as honest as you like.
    std::string server_signature =
        "MarshmallowStack/9.9.9 (a bunch of marshmallows running on hopes and dreams)";
    bool        hacker_troll        = true;  // honeypots + decoy headers
    bool        tarpit_scanners     = false; // slow-drip known scanner paths
    int         tarpit_ms           = 15000; // max drip time per tarpitted conn
    std::string tarpit_secret       = "flag{n1ce_try_but_these_marshmallows_are_fake}";

    // Per-IP offender memory: an IP that touches honeypots gets progressively
    // punished — after `offender_threshold` hits it is auto-tarpitted (or
    // instantly dropped if tarpit_scanners is off) on EVERY request until it
    // stays clean for `offender_cooldown_s` seconds.
    int         offender_threshold   = 3;      // honeypot hits before punishment
    int         offender_cooldown_s  = 3600;   // forgive after 1h quiet
    size_t      max_tracked_offenders = 10000;  // memory guard

    // WebSocket support: routes registered here upgrade automatically.
    // Handler signature: (req, socket) — you own the socket afterwards.
    // (See server.on_websocket())
};

// ---------------------------------------------------------------------------
// WebSocket — minimal RFC 6455 helpers (server side). Zero dependencies:
// built-in SHA-1 for the handshake and a frame codec.
// ---------------------------------------------------------------------------

namespace ws {

/// Compute the Sec-WebSocket-Accept value for a given Sec-WebSocket-Key.
std::string accept_key(const std::string& sec_key);

struct Frame {
    enum Opcode : uint8_t {
        Continuation = 0x0, Text = 0x1, Binary = 0x2, Close = 0x8,
        Ping = 0x9, Pong = 0xA
    };
    bool fin = true;
    uint8_t opcode = Text;
    std::string payload;
};

/// Encode one frame (client data is always masked by the peer; server->client
/// frames are unmasked per RFC 6455).
std::string encode_frame(uint8_t opcode, std::string_view payload, bool fin = true);

/// Decode result for a buffer that may hold zero or more frames.
struct Decoded {
    std::vector<Frame> frames;
    size_t consumed = 0;      // bytes consumed (frames fully present)
    bool need_more = false;   // incomplete frame at end of buffer
};
Decoded decode_frames(std::string_view buf);

} // namespace ws

// SHA-1 (public-domain style implementation) and Base64 used by the WS handshake.
namespace detail {
std::string sha1_hex_raw(const std::string& msg);   // 20 raw bytes
std::string base64_encode(std::string_view in);
} // namespace detail

// ---------------------------------------------------------------------------
// Small string utilities
// ---------------------------------------------------------------------------

namespace detail {

inline std::string to_lower(std::string_view s) {
    std::string out(s);
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

inline void trim_inplace(std::string& s) {
    size_t b = s.find_first_not_of(" \t");
    size_t e = s.find_last_not_of(" \t");
    if (b == std::string::npos) { s.clear(); return; }
    s = s.substr(b, e - b + 1);
}

inline std::string url_decode(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
            auto hexval = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            int hi = hexval(s[i + 1]), lo = hexval(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        if (s[i] == '+') out.push_back(' ');
        else out.push_back(s[i]);
    }
    return out;
}

} // namespace detail

// ---------------------------------------------------------------------------
// MIME types — Blazor/WASM-critical types first.
// ---------------------------------------------------------------------------

inline const char* mime_for_extension(std::string_view ext) {
    // Exact matches that matter most for Blazor:
    if (ext == ".wasm") return "application/wasm";
    if (ext == ".dll")  return "application/octet-stream";
    if (ext == ".pdb")  return "application/octet-stream";
    if (ext == ".dat")  return "application/octet-stream";
    if (ext == ".blat") return "application/octet-stream";
    if (ext == ".bin")  return "application/octet-stream";

    switch (ext.size() >= 2 ? ext[1] : '\0') {
    case 'h': // .html .htm .htc
        if (ext == ".html" || ext == ".htm") return "text/html; charset=utf-8";
        break;
    case 'j':
        if (ext == ".js")  return "text/javascript; charset=utf-8";
        if (ext == ".json") return "application/json";
        if (ext == ".jpg" || ext == ".jpeg") return "image/jpeg";
        break;
    case 'c':
        if (ext == ".css") return "text/css; charset=utf-8";
        if (ext == ".csv") return "text/csv";
        break;
    case 'p':
        if (ext == ".png") return "image/png";
        if (ext == ".pdf") return "application/pdf";
        break;
    case 's':
        if (ext == ".svg") return "image/svg+xml";
        if (ext == ".woff2") return "font/woff2";
        break;
    case 'w':
        if (ext == ".woff") return "font/woff";
        if (ext == ".webp") return "image/webp";
        if (ext == ".webmanifest") return "application/manifest+json";
        break;
    case 't':
        if (ext == ".txt") return "text/plain; charset=utf-8";
        if (ext == ".ttf") return "font/ttf";
        break;
    case 'g':
        if (ext == ".gif") return "image/gif";
        break;
    case 'i':
        if (ext == ".ico") return "image/x-icon";
        break;
    case 'm':
        if (ext == ".mjs") return "text/javascript; charset=utf-8";
        if (ext == ".mp4") return "video/mp4";
        if (ext == ".mp3") return "audio/mpeg";
        break;
    case 'x':
        if (ext == ".xml") return "application/xml";
        if (ext == ".xlsx") return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
        if (ext == ".docx") return "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
        if (ext == ".zip") return "application/zip";
        break;
    default:
        break;
    }
    if (ext == ".otf") return "font/otf";
    if (ext == ".eot") return "application/vnd.ms-fontobject";
    if (ext == ".avif") return "image/avif";
    if (ext == ".map") return "application/json";
    return "application/octet-stream"; // safe default: download instead of sniff
}

inline const char* status_message(int code) {
    switch (code) {
    case 200: return "OK";
    case 204: return "No Content";
    case 206: return "Partial Content";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 304: return "Not Modified";
    case 400: return "Bad Request";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 408: return "Request Timeout";
    case 411: return "Length Required";
    case 413: return "Payload Too Large";
    case 414: return "URI Too Long";
    case 431: return "Request Header Fields Too Large";
    case 500: return "Internal Server Error";
    case 501: return "Not Implemented";
    case 503: return "Service Unavailable";
    default:  return "Unknown";
    }
}

// ---------------------------------------------------------------------------
// Request / Response
// ---------------------------------------------------------------------------

struct Request {
    std::string method;
    std::string target;   // raw request target "/path?query"
    std::string path;     // percent-decoded path
    std::string query;    // raw query string without '?'
    std::string version;  // "HTTP/1.1"
    std::unordered_map<std::string, std::string> headers;  // keys lower-case
    std::unordered_map<std::string, std::string> params;   // router ':params'
    std::string body;
    std::string client_ip;

    bool has_header(const char* name) const { return headers.count(name) != 0; }
    std::string header(const char* name) const {
        auto it = headers.find(name);
        return it == headers.end() ? std::string{} : it->second;
    }

    bool wants_keepalive() const {
        auto c = header("connection");
        if (version == "HTTP/1.0") return detail::to_lower(c) == "keep-alive";
        return detail::to_lower(c) != "close";
    }
};

class Response {
public:
    int status = 200;
    std::unordered_map<std::string, std::string> headers;
    std::string body;

    // When set, `body` is ignored and bytes stream straight from this file.
    struct FileBody {
        FileHandle file;
        uint64_t offset = 0;
        uint64_t length = 0;
    };
    std::optional<FileBody> file_body;

    void set_header(std::string k, std::string v) { headers[std::move(k)] = std::move(v); }
    void set_content(std::string mime, std::string data) {
        set_header("Content-Type", std::move(mime));
        body = std::move(data);
    }
    void set_json(std::string data) { set_content("application/json", std::move(data)); }
};

// ---------------------------------------------------------------------------
// Router — exact segments > ':param' segments > trailing '*' wildcard.
// ---------------------------------------------------------------------------

class Router {
public:
    using Handler = std::function<void(Request&, Response&)>;

    void add(std::string method, std::string pattern, Handler h) {
        Route r;
        r.method = detail::to_lower(method);
        r.parts = split_path(pattern);
        r.handler = std::move(h);
        std::lock_guard<std::mutex> lk(mu_);
        routes_.push_back(std::move(r));
    }
    void get(std::string p, Handler h)  { add("GET", p, std::move(h)); }
    void post(std::string p, Handler h) { add("POST", p, std::move(h)); }
    void put(std::string p, Handler h)  { add("PUT", p, std::move(h)); }
    void del(std::string p, Handler h)  { add("DELETE", p, std::move(h)); }

    bool match(Request& req, Response& res) const {
        auto parts = split_path(req.path);
        std::lock_guard<std::mutex> lk(mu_);
        const Route* best = nullptr;
        size_t best_score = 0;
        for (const auto& r : routes_) {
            if (r.method != detail::to_lower(req.method)) continue;
            size_t score = score_route(r.parts, parts);
            if (score > best_score) { best_score = score; best = &r; }
        }
        if (!best) return false;
        extract_params(best->parts, parts, req.params);
        best->handler(req, res);
        return true;
    }

private:
    struct Route {
        std::string method;
        std::vector<std::string> parts;
        Handler handler;
    };

    static std::vector<std::string> split_path(std::string_view path) {
        std::vector<std::string> out;
        size_t i = 0;
        while (i < path.size()) {
            while (i < path.size() && path[i] == '/') ++i;
            size_t j = i;
            while (j < path.size() && path[j] != '/') ++j;
            if (j > i) out.emplace_back(path.substr(i, j - i));
            i = j;
        }
        return out;
    }

    // 0 = no match; higher = better (exact beats param beats wildcard).
    static size_t score_route(const std::vector<std::string>& rp,
                              const std::vector<std::string>& pp) {
        bool wildcard = !rp.empty() && rp.back() == "*";
        size_t fixed = wildcard ? rp.size() - 1 : rp.size();
        if (pp.size() != rp.size() && !(wildcard && pp.size() > fixed)) return 0;
        size_t score = 1;
        for (size_t i = 0; i < fixed; ++i) {
            if (!rp[i].empty() && rp[i][0] == ':') score += 2;
            else if (rp[i] == pp[i]) score += 4;
            else return 0;
        }
        return score;
    }

    static void extract_params(const std::vector<std::string>& rp,
                               const std::vector<std::string>& pp,
                               std::unordered_map<std::string, std::string>& out) {
        size_t n = std::min(rp.size(), pp.size());
        for (size_t i = 0; i < n; ++i)
            if (!rp[i].empty() && rp[i][0] == ':')
                out[rp[i].substr(1)] = detail::url_decode(pp[i]);
    }

    mutable std::mutex mu_;
    std::vector<Route> routes_;
};

// ---------------------------------------------------------------------------
// Incremental HTTP/1.x parser. Feed bytes; when a full request head is
// available it returns true and fills `out`. Body bytes are consumed from
// the same buffer according to Content-Length (chunked TE → 501 upstream).
// ---------------------------------------------------------------------------

struct ParseResult {
    enum class State { NeedMoreData, Ok, Error };
    State state = State::NeedMoreData;
    const char* error = nullptr;
    size_t consumed = 0;  // bytes eaten from the buffer when state==Ok
};

inline ParseResult parse_http_request(std::string& buf, size_t max_head,
                                      size_t max_body, Request& out) {
    ParseResult pr;
    size_t head_end = buf.find("\r\n\r\n");
    if (head_end == std::string::npos) {
        if (buf.find("\n\n") != std::string::npos ||
            (buf.size() > max_head))
            { pr.state = ParseResult::State::Error; pr.error = "malformed request"; }
        return pr;
    }
    size_t head_len = head_end + 4;
    if (head_len > max_head) {
        pr.state = ParseResult::State::Error; pr.error = "headers too large";
        return pr;
    }

    std::string_view head(buf.data(), head_len);
    // --- request line ---
    size_t line_end = head.find("\r\n");
    std::string_view req_line = head.substr(0, line_end);

    auto first_sp = req_line.find(' ');
    auto second_sp = req_line.find(' ', first_sp == std::string::npos ? 0 : first_sp + 1);
    if (first_sp == std::string::npos || second_sp == std::string::npos) {
        pr.state = ParseResult::State::Error; pr.error = "bad request line";
        return pr;
    }
    out.method.assign(req_line.substr(0, first_sp));
    out.target.assign(req_line.substr(first_sp + 1, second_sp - first_sp - 1));
    out.version.assign(req_line.substr(second_sp + 1));
    if (out.version != "HTTP/1.1" && out.version != "HTTP/1.0") {
        pr.state = ParseResult::State::Error; pr.error = "unsupported version";
        return pr;
    }

    // split target into path + query, decode path
    std::string_view t(out.target);
    size_t qpos = t.find('?');
    std::string_view raw_path = qpos == std::string_view::npos ? t : t.substr(0, qpos);
    out.query = qpos == std::string_view::npos ? "" : std::string(t.substr(qpos + 1));
    // strip fragment (browsers shouldn't send one, but be tolerant)
    size_t frag = raw_path.find('#');
    if (frag != std::string_view::npos) raw_path = raw_path.substr(0, frag);
    out.path = detail::url_decode(raw_path);
    if (out.path.empty()) out.path = "/";
    // normalize: collapse duplicate slashes
    std::string norm;
    norm.reserve(out.path.size());
    for (char c : out.path) {
        if (c == '/' && !norm.empty() && norm.back() == '/') continue;
        norm.push_back(c);
    }
    out.path = norm.empty() ? "/" : norm;

    // --- headers ---
    size_t pos = line_end + 2;
    while (pos < head.size()) {
        size_t eol = head.find("\r\n", pos);
        if (eol == std::string_view::npos || eol == pos) break;
        std::string_view line = head.substr(pos, eol - pos);
        pos = eol + 2;
        size_t colon = line.find(':');
        if (colon == std::string_view::npos) continue;
        std::string key = detail::to_lower(line.substr(0, colon));
        std::string val(line.substr(colon + 1));
        detail::trim_inplace(val);
        auto it = out.headers.find(key);
        if (it != out.headers.end()) { it->second += ", " + val; }
        else out.headers.emplace(std::move(key), std::move(val));
    }

    // --- body length ---
    size_t body_len = 0;
    auto te = out.header("transfer-encoding");
    if (!te.empty()) {
        if (detail::to_lower(te).find("chunked") != std::string::npos) {
            pr.state = ParseResult::State::Error; pr.error = "chunked not supported";
            return pr;
        }
    } else {
        auto cl = out.header("content-length");
        if (!cl.empty()) {
            char* endp = nullptr;
            unsigned long long v = std::strtoull(cl.c_str(), &endp, 10);
            if (!cl.empty() && endp && *endp == '\0') body_len = static_cast<size_t>(v);
            else { pr.state = ParseResult::State::Error; pr.error = "bad content-length"; return pr; }
        }
    }
    if (body_len > max_body) {
        pr.state = ParseResult::State::Error; pr.error = "body too large";
        return pr;
    }

    size_t total = head_len + body_len;
    if (buf.size() < total) return pr;  // NeedMoreData

    out.body.assign(buf.data() + head_len, body_len);
    pr.consumed = total;
    pr.state = ParseResult::State::Ok;
    return pr;
}

// ---------------------------------------------------------------------------
// LiveStats — server telemetry snapshot.
// ---------------------------------------------------------------------------

struct StatsSnapshot {
    double uptime_seconds = 0;
    uint64_t total_requests = 0;
    uint64_t total_responses_2xx = 0;
    uint64_t total_responses_3xx = 0;
    uint64_t total_responses_4xx = 0;
    uint64_t total_responses_5xx = 0;
    uint64_t total_honeypot_hits = 0;
    size_t   punished_offenders = 0;
    size_t   tracked_offenders = 0;
    uint64_t bytes_sent = 0;
    uint64_t cache_hits = 0;
    uint64_t cache_misses = 0;      // populated from hot cache counters
    uint64_t ws_connections_total = 0;
    uint64_t active_connections = 0;
    int      worker_threads = 0;

    // Top requested paths (path, count), most-hit first. Capped at 10.
    std::vector<std::pair<std::string, uint64_t>> top_paths;

    // Rolling per-second request rate over the last 60s.
    std::vector<uint64_t> requests_per_second;
};

// ---------------------------------------------------------------------------
// Server — owns listener, thread pool, router, static handler.
// ---------------------------------------------------------------------------

class Connection;

class Server {
public:
    explicit Server(ServerConfig cfg = {});
    ~Server();

    Router&      router();
    ServerConfig& config();

    /// Register a WebSocket endpoint. When a GET arrives with Upgrade:
    /// websocket at `path`, Blaze performs the RFC 6455 handshake and invokes
    /// handler(sock, req) on a worker thread; the handler owns the socket
    /// (send/recv ws:: frames) and must close it when done.
    void on_websocket(const std::string& path,
                      std::function<void(socket_t, const Request&)> handler);

    /// Called whenever someone probes a honeypot path (/admin, /.env, etc.).
    /// Default: prints a snarky line to stdout when verbose/access-log is on.
    void on_honeypot(std::function<void(const Request&)> cb);

    /// Extra decoy headers attached to every response (X-Powered-By etc.),
    /// for maximum fingerprint confusion.
    void add_decoy_header(std::string name, std::string value);

    /// Offender registry: how many honeypot strikes an IP has, and whether
    /// it's currently in punish mode. Exposed so hosts can build dashboards.
    int  offender_strikes(const std::string& ip) const;
    bool is_punished(const std::string& ip) const;
    void forgive(const std::string& ip);   // manual pardon

    /// Live telemetry snapshot for dashboards (/api/stats).
    StatsSnapshot stats() const;

    /// Exposed for benchmarking: run one full request pipeline (router +
    /// static handler) without any socket I/O.
    void bench_dispatch(Request& req, Response& res) { dispatch(req, res); }

    // Creates the listening socket and starts the accept loop. Returns 0 on
    // success. Call wait() afterwards to block, or run your own loop.
    int start();

    // Blocks the calling thread until stop() is invoked (e.g. from a signal).
    void wait();

    // Graceful-ish shutdown: closes listener, drains worker threads.
    void stop();

private:
    friend class Connection;
    void accept_loop();
    void handle_connection(socket_t sock, std::string peer_ip);
    void dispatch(Request& req, Response& res);
    void handle_websocket_upgrade(socket_t sock, Request& req);
    bool is_websocket_route(const std::string& path);
    void record_request_metrics(const Request& req, int status, size_t body_bytes);

public:
    void log_access(const Request& req, int status, size_t bytes_out);

private:

    ServerConfig cfg_;
    Router router_;
    std::unique_ptr<class ThreadPool> pool_;
    std::unique_ptr<class StaticFileHandler> static_handler_;
    std::unordered_map<std::string, std::function<void(socket_t, const Request&)>> ws_routes_;
    std::mutex ws_mu_;
    struct Offender {
        int strikes = 0;
        int64_t last_seen = 0;     // unix seconds of last honeypot hit
        int64_t punished_until = 0; // 0 = not punished
        uint64_t requests_served_while_punished = 0;
    };
    mutable std::mutex offenders_mu_;
    std::unordered_map<std::string, Offender> offenders_;

    std::function<void(const Request&)> honeypot_cb_;
    std::vector<std::pair<std::string, std::string>> decoy_headers_;
    std::atomic<uint64_t> honeypot_hits_{0};
    std::atomic<uint64_t> tarpit_active_{0};
    std::atomic<uint64_t> bytes_sent_{0};
    std::atomic<uint64_t> responses_2xx_{0};
    std::atomic<uint64_t> responses_3xx_{0};
    std::atomic<uint64_t> responses_4xx_{0};
    std::atomic<uint64_t> responses_5xx_{0};
    std::atomic<uint64_t> active_connections_{0};
    std::atomic<uint64_t> ws_connections_{0};
    mutable std::mutex paths_mu_;
    std::unordered_map<std::string, uint64_t> path_counts_;
    mutable std::chrono::steady_clock::time_point start_time_;
    static constexpr size_t kRateWindow = 60;
    mutable std::mutex rate_mu_;
    std::vector<uint64_t> rate_buckets_;     // kRateWindow entries
    std::chrono::steady_clock::time_point rate_window_start_;

    // Returns true if this request should be punished (tarpit/drop).
    bool register_honeypot_hit(const Request& req);
    bool check_punished(const std::string& ip);
    bool is_honeypot_path(const std::string& path) const;
    socket_t listen_sock_ = kInvalidSocket;
    std::thread accept_thread_;
    std::atomic<bool> running_{false};
    std::atomic<uint64_t> total_requests_{0};
    std::mutex log_mu_;
};

} // namespace blaze

// ---------------------------------------------------------------------------
// Implementation
// ---------------------------------------------------------------------------
