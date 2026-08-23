// server_impl.cpp — Blaze Server + Connection implementation.

#include "http_server.hpp"
#include "http_server_internal.hpp"

#include <cstdio>
#include <cstring>
#include <ctime>
#include <chrono>

namespace blaze {

// ---------------------------------------------------------------------------
// ThreadPool
// ---------------------------------------------------------------------------

class ThreadPool {
public:
    explicit ThreadPool(size_t n) : stop_(false) {
        workers_.reserve(n);
        for (size_t i = 0; i < n; ++i)
            workers_.emplace_back([this] { worker_loop(); });
    }
    ~ThreadPool() { shutdown(); }

    void post(std::function<void()> job) {
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (stop_) return;
            queue_.push_back(std::move(job));
        }
        cv_.notify_one();
    }

    void shutdown() {
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (stop_) return;
            stop_ = true;
        }
        cv_.notify_all();
        for (auto& w : workers_)
            if (w.joinable()) w.join();
        workers_.clear();
    }

private:
    void worker_loop() {
        for (;;) {
            std::function<void()> job;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_.wait(lk, [this] { return stop_ || !queue_.empty(); });
                if (stop_ && queue_.empty()) return;
                job = std::move(queue_.front());
                queue_.pop_front();
            }
            job();
        }
    }

    std::vector<std::thread> workers_;
    std::deque<std::function<void()>> queue_;
    std::mutex mu_;
    std::condition_variable cv_;
    bool stop_;
};

// ---------------------------------------------------------------------------
// Connection
// ---------------------------------------------------------------------------

class Connection {
public:
    Connection(socket_t sock, Server* server, std::string peer_ip)
        : sock_(sock), server_(server), peer_ip_(std::move(peer_ip)) {}
    ~Connection() { close(); }

    void serve();

private:
    enum class IoResult { Ok, Closed, Timeout, Error };

    socket_t sock_;
    Server* server_;
    std::string peer_ip_;
    std::string in_buf_;

    IoResult fill_buffer(int timeout_ms);
    bool send_all(std::string_view data);
    bool send_body(const Response& res);
    void close();

    /// Slow-drip bytes to waste a scanner's time. Sends 1 byte every ~250ms.
    void tarpit_drip(int max_ms);
};

// ---------------------------------------------------------------------------
// Server lifecycle
// ---------------------------------------------------------------------------

Server::Server(ServerConfig cfg)
    : cfg_(std::move(cfg)) {
    if (cfg_.num_threads <= 0) {
        unsigned hc = std::thread::hardware_concurrency();
        cfg_.num_threads = static_cast<int>(hc ? hc : 4);
    }
    pool_ = std::make_unique<ThreadPool>(static_cast<size_t>(cfg_.num_threads));
    static_handler_ = std::make_unique<StaticFileHandler>(cfg_);
    start_time_ = std::chrono::steady_clock::now();
    rate_window_start_ = start_time_;
    rate_buckets_.assign(kRateWindow, 0);
}

Server::~Server() { stop(); }

Router& Server::router() { return router_; }
ServerConfig& Server::config() { return cfg_; }

void Server::on_websocket(const std::string& path,
                          std::function<void(socket_t, const Request&)> handler) {
    std::lock_guard<std::mutex> lk(ws_mu_);
    ws_routes_[path] = std::move(handler);
}

void Server::on_honeypot(std::function<void(const Request&)> cb) {
    honeypot_cb_ = std::move(cb);
}

void Server::add_decoy_header(std::string name, std::string value) {
    decoy_headers_.emplace_back(std::move(name), std::move(value));
}

// Classic scanner bait: paths every dumb bot pokes at.
bool Server::is_honeypot_path(const std::string& path) const {
    static const char* baits[] = {
        "/admin", "/administrator", "/phpmyadmin", "/wp-admin", "/wp-login.php",
        "/.env", "/.git/config", "/.git/HEAD", "/config.php", "/shell.php",
        "/cgi-bin/", "/manager/html", "/solr/", "/actuator", "/console",
        "/xmlrpc.php", "/vendor/phpunit", "/eval-stdin.php", "/.aws/credentials",
        "/backup.sql", "/dump.sql", "/database.sql", "/robots.txt.bak",
        "/etc/passwd", "/windows/win.ini", "/api/v1/secrets", "/teapot"
    };
    for (const char* b : baits) {
        size_t bl = std::strlen(b);
        if (path.size() >= bl && path.compare(0, bl, b) == 0) return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Per-IP offender registry — honeypot strikes escalate to punish mode.
// ---------------------------------------------------------------------------

static int64_t now_unix_s() {
    return static_cast<int64_t>(std::time(nullptr));
}

bool Server::register_honeypot_hit(const Request& req) {
    std::lock_guard<std::mutex> lk(offenders_mu_);

    // Memory guard: evict expired entries when saturated; pathological case,
    // start over rather than grow unbounded.
    if (offenders_.size() >= cfg_.max_tracked_offenders) {
        const int64_t now = now_unix_s();
        for (auto it = offenders_.begin(); it != offenders_.end();) {
            if (now - it->second.last_seen > cfg_.offender_cooldown_s)
                it = offenders_.erase(it);
            else ++it;
        }
        if (offenders_.size() >= cfg_.max_tracked_offenders)
            offenders_.clear();
    }

    Offender& o = offenders_[req.client_ip];
    o.strikes += 1;
    o.last_seen = now_unix_s();
    if (o.strikes >= cfg_.offender_threshold)
        o.punished_until = now_unix_s() + cfg_.offender_cooldown_s;
    return o.punished_until > 0;
}

bool Server::check_punished(const std::string& ip) {
    std::lock_guard<std::mutex> lk(offenders_mu_);
    auto it = offenders_.find(ip);
    if (it == offenders_.end()) return false;
    Offender& o = it->second;
    if (o.punished_until == 0) return false;
    const int64_t now = now_unix_s();
    if (now >= o.punished_until) {
        offenders_.erase(it);   // cooldown elapsed: forgive
        return false;
    }
    o.requests_served_while_punished++;
    return true;
}

int Server::offender_strikes(const std::string& ip) const {
    std::lock_guard<std::mutex> lk(offenders_mu_);
    auto it = offenders_.find(ip);
    return it == offenders_.end() ? 0 : it->second.strikes;
}

bool Server::is_punished(const std::string& ip) const {
    std::lock_guard<std::mutex> lk(offenders_mu_);
    auto it = offenders_.find(ip);
    return it != offenders_.end() && it->second.punished_until > now_unix_s();
}

void Server::forgive(const std::string& ip) {
    std::lock_guard<std::mutex> lk(offenders_mu_);
    offenders_.erase(ip);
}

// ---------------------------------------------------------------------------
// LiveStats
// ---------------------------------------------------------------------------

StatsSnapshot Server::stats() const {
    StatsSnapshot st;
    st.uptime_seconds = std::chrono::duration<double>(
        std::chrono::steady_clock::now() - start_time_).count();
    st.total_requests = total_requests_.load(std::memory_order_relaxed);
    st.total_responses_2xx = responses_2xx_.load(std::memory_order_relaxed);
    st.total_responses_3xx = responses_3xx_.load(std::memory_order_relaxed);
    st.total_responses_4xx = responses_4xx_.load(std::memory_order_relaxed);
    st.total_responses_5xx = responses_5xx_.load(std::memory_order_relaxed);
    st.total_honeypot_hits = honeypot_hits_.load(std::memory_order_relaxed);
    st.bytes_sent = bytes_sent_.load(std::memory_order_relaxed);
    st.active_connections = active_connections_.load(std::memory_order_relaxed);
    st.ws_connections_total = ws_connections_.load(std::memory_order_relaxed);
    st.worker_threads = cfg_.num_threads;

    {
        std::lock_guard<std::mutex> lk(paths_mu_);
        std::vector<std::pair<std::string, uint64_t>> v(path_counts_.begin(),
                                                        path_counts_.end());
        std::partial_sort(v.begin(),
                          v.begin() + std::min<size_t>(10, v.size()), v.end(),
                          [](auto& a, auto& b) { return a.second > b.second; });
        v.resize(std::min<size_t>(10, v.size()));
        st.top_paths = std::move(v);
    }
    {
        std::lock_guard<std::mutex> lk(rate_mu_);
        st.requests_per_second = rate_buckets_;
    }
    // Offender counts (punished = currently active)
    {
        std::lock_guard<std::mutex> lk(offenders_mu_);
        st.tracked_offenders = offenders_.size();
        const int64_t now = static_cast<int64_t>(std::time(nullptr));
        for (auto& [ip, o] : offenders_)
            if (o.punished_until > now) st.punished_offenders++;
    }
    // Cache counters come from the static handler
    if (static_handler_) {
        auto [hits, misses] = static_handler_->cache_counters();
        st.cache_hits = hits;
        st.cache_misses = misses;
    }
    return st;
}

void Server::record_request_metrics(const Request& req, int status,
                                    size_t body_bytes) {
    if (status >= 200 && status < 300) responses_2xx_.fetch_add(1, std::memory_order_relaxed);
    else if (status < 400) responses_3xx_.fetch_add(1, std::memory_order_relaxed);
    else if (status < 500) responses_4xx_.fetch_add(1, std::memory_order_relaxed);
    else responses_5xx_.fetch_add(1, std::memory_order_relaxed);

    bytes_sent_.fetch_add(body_bytes, std::memory_order_relaxed);

    {
        std::lock_guard<std::mutex> lk(paths_mu_);
        path_counts_[req.path]++;   // top-N tracking
        if (path_counts_.size() > 512) {   // memory guard
            // drop least-hit entries (simple: clear smallest half)
            std::vector<std::pair<std::string, uint64_t>> v(
                path_counts_.begin(), path_counts_.end());
            std::nth_element(v.begin(), v.begin() + v.size()/2, v.end(),
                             [](auto& a, auto& b){ return a.second > b.second; });
            path_counts_.clear();
            for (size_t i = 0; i <= v.size()/2; ++i)
                path_counts_[v[i].first] = v[i].second;
        }
    }
    {
        std::lock_guard<std::mutex> lk(rate_mu_);
        auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - rate_window_start_).count();
        if (elapsed >= static_cast<long long>(kRateWindow)) {
            // shift window
            size_t shift = std::min<size_t>(static_cast<size_t>(elapsed), kRateWindow);
            std::rotate(rate_buckets_.begin(),
                        rate_buckets_.begin() + (kRateWindow - (shift ? kRateWindow - 0 : 0)),
                        rate_buckets_.end());
            std::fill(rate_buckets_.begin(), rate_buckets_.end(), 0);
            rate_window_start_ = std::chrono::steady_clock::now();
        } else if (elapsed >= 0 &&
                   elapsed < static_cast<long long>(rate_buckets_.size())) {
            rate_buckets_[static_cast<size_t>(elapsed)]++;
        }
    }
}

// ---------------------------------------------------------------------------
// WebSocket upgrade + dispatch
// ---------------------------------------------------------------------------

bool Server::is_websocket_route(const std::string& path) {
    std::lock_guard<std::mutex> lk(ws_mu_);
    return ws_routes_.count(path) != 0;
}

void Server::handle_websocket_upgrade(socket_t sock, Request& req) {
    std::string key = req.header("sec-websocket-key");
    if (key.empty()) return;
    std::string accept = ws::accept_key(key);
    std::string resp =
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Accept: " + accept + "\r\n\r\n";
    size_t sent = 0;
    while (sent < resp.size()) {
        int n = ::send(sock, resp.data() + sent,
                       static_cast<int>(resp.size() - sent), 0);
        if (n <= 0) return;
        sent += static_cast<size_t>(n);
    }
    std::lock_guard<std::mutex> lk(ws_mu_);
    auto it = ws_routes_.find(req.path);
    if (it != ws_routes_.end()) it->second(sock, req);
}

void Server::dispatch(Request& req, Response& res) {
    try {
        if (router_.match(req, res)) return;   // handler already ran
        if (!static_handler_->handle(req, res)) {
            res.status = 404;
            res.set_content("text/plain; charset=utf-8", "Not Found\n");
        }
    } catch (...) {
        res = Response{};
        res.status = 500;
        res.set_content("text/plain; charset=utf-8", "Internal Server Error\n");
    }
}

int Server::start() {
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }
#endif

    listen_sock_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (!socket_valid(listen_sock_)) {
        std::fprintf(stderr, "socket() failed\n");
        return 1;
    }

    int reuse = 1;
    setsockopt(listen_sock_, SOL_SOCKET, SO_REUSEADDR,
               reinterpret_cast<const char*>(&reuse), sizeof(reuse));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(cfg_.port));
    if (inet_pton(AF_INET, cfg_.bind_address.c_str(), &addr.sin_addr) != 1) {
        std::fprintf(stderr, "invalid bind address: %s\n", cfg_.bind_address.c_str());
        return 1;
    }

    if (bind(listen_sock_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        std::fprintf(stderr, "bind(%s:%d) failed (error %d)\n",
                     cfg_.bind_address.c_str(), cfg_.port,
                     static_cast<int>(
#ifdef _WIN32
                         WSAGetLastError()
#else
                         errno
#endif
                         ));
        return 1;
    }
    if (listen(listen_sock_, 1024) != 0) {
        std::fprintf(stderr, "listen() failed\n");
        return 1;
    }

    running_ = true;
    accept_thread_ = std::thread([this] { accept_loop(); });

    std::printf("BLAZE ⚡ serving %s on http://%s:%d/ (%d threads, %zu MB hot cache)\n",
                cfg_.web_root.c_str(), cfg_.bind_address.c_str(), cfg_.port,
                cfg_.num_threads, cfg_.hot_cache_bytes / (1024 * 1024));
    return 0;
}

void Server::accept_loop() {
    while (running_) {
        sockaddr_in peer{};
#ifdef _WIN32
        int peer_len = static_cast<int>(sizeof(peer));
#else
        socklen_t peer_len = sizeof(peer);
#endif
        socket_t cs = accept(listen_sock_, reinterpret_cast<sockaddr*>(&peer),
                             &peer_len);
        if (!socket_valid(cs)) {
            if (!running_) return;
            continue;
        }

        char ipbuf[INET_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET, &peer.sin_addr, ipbuf, sizeof(ipbuf));
        std::string peer_ip = ipbuf;

        pool_->post([this, cs, peer_ip] { handle_connection(cs, peer_ip); });
    }
}

void Server::handle_connection(socket_t sock, std::string peer_ip) {
    Connection conn(sock, this, std::move(peer_ip));
    conn.serve();
}

void Server::wait() {
    while (running_)
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
}

void Server::stop() {
    running_ = false;
    if (socket_valid(listen_sock_)) {
        close_socket(listen_sock_);
        listen_sock_ = kInvalidSocket;
    }
    if (accept_thread_.joinable()) accept_thread_.join();
    if (pool_) pool_->shutdown();
}

void Server::log_access(const Request& req, int status, size_t bytes_out) {
    if (!cfg_.access_log && !cfg_.verbose) return;
    std::lock_guard<std::mutex> lk(log_mu_);

    if (cfg_.access_log) {
        char ts[32];
        std::time_t now = std::time(nullptr);
        std::tm tmv{};
#ifdef _WIN32
        localtime_s(&tmv, &now);
#else
        localtime_r(&now, &tmv);
#endif
        std::strftime(ts, sizeof(ts), "%d/%b/%Y:%H:%M:%S %z", &tmv);
        std::printf("%s - - [%s] \"%s %s %s\" %d %zu\n",
                    req.client_ip.c_str(), ts, req.method.c_str(),
                    req.target.c_str(), req.version.c_str(), status, bytes_out);
    } else {
        std::printf("%s %-7s %s -> %d (%zu bytes)\n", req.client_ip.c_str(),
                    req.method.c_str(), req.target.c_str(), status, bytes_out);
    }
}

// --------------------------- Connection impl -------------------------------

Connection::IoResult Connection::fill_buffer(int timeout_ms) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(sock_, &rfds);
    timeval tv{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
#ifdef _WIN32
    int rc = select(0, &rfds, nullptr, nullptr, &tv);
#else
    int rc = select(sock_ + 1, &rfds, nullptr, nullptr, &tv);
#endif
    if (rc == 0) return IoResult::Timeout;
    if (rc < 0) return IoResult::Error;

    char tmp[16384];
    int n = ::recv(sock_, tmp, sizeof(tmp), 0);
    if (n == 0) return IoResult::Closed;
    if (n < 0) {
#ifdef _WIN32
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK || err == WSAEINTR) return IoResult::Timeout;
#else
        if (errno == EAGAIN || errno == EINTR) return IoResult::Timeout;
#endif
        return IoResult::Error;
    }
    in_buf_.append(tmp, static_cast<size_t>(n));
    return IoResult::Ok;
}

bool Connection::send_all(std::string_view data) {
    size_t sent = 0;
    while (sent < data.size()) {
        size_t chunk = std::min<size_t>(data.size() - sent, 1u << 20);
        int n = ::send(sock_, data.data() + sent, static_cast<int>(chunk), 0);
        if (n > 0) {
            sent += static_cast<size_t>(n);
            continue;
        }
#ifdef _WIN32
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK || err == WSAEINTR) {
#else
        if (errno == EAGAIN || errno == EINTR) {
#endif
            fd_set wfds;
            FD_ZERO(&wfds);
            FD_SET(sock_, &wfds);
            timeval tv{30, 0};
#ifdef _WIN32
            if (select(0, nullptr, &wfds, nullptr, &tv) <= 0) return false;
#else
            if (select(sock_ + 1, nullptr, &wfds, nullptr, &tv) <= 0) return false;
#endif
            continue;
        }
        return false;
    }
    return true;
}

bool Connection::send_body(const Response& res) {
    if (res.file_body && res.file_body->length > 0) {
        std::vector<char> buf(256 * 1024);
        uint64_t remaining = res.file_body->length;
#ifdef _WIN32
        LARGE_INTEGER li;
        li.QuadPart = static_cast<LONGLONG>(res.file_body->offset);
        if (SetFilePointerEx(res.file_body->file.handle, li, nullptr,
                             FILE_BEGIN) == INVALID_SET_FILE_POINTER)
            return false;
#else
        if (lseek(res.file_body->file.fd,
                  static_cast<off_t>(res.file_body->offset), SEEK_SET) < 0)
            return false;
#endif
        while (remaining > 0) {
            size_t want =
                static_cast<size_t>(std::min<uint64_t>(remaining, buf.size()));
#ifdef _WIN32
            DWORD got = 0;
            if (!ReadFile(res.file_body->file.handle, buf.data(),
                          static_cast<DWORD>(want), &got, nullptr) ||
                got == 0)
                return false;
#else
            ssize_t got = ::read(res.file_body->file.fd, buf.data(), want);
            if (got <= 0) return false;
#endif
            if (!send_all(std::string_view(buf.data(), static_cast<size_t>(got))))
                return false;
            remaining -= got;
        }
        return true;
    }
    if (!res.body.empty()) return send_all(res.body);
    return true;
}

void Connection::tarpit_drip(int max_ms) {
    static const char* drip =
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
        "Server: MarshmallowStack/9.9.9\r\n\r\n"
        "5\r\nstart\r\n";
    send_all(drip);
    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::milliseconds(max_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        send_all(".");
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
}

void Connection::close() {
    if (socket_valid(sock_)) {
#ifdef _WIN32
        shutdown(sock_, SD_SEND);
        char sink[512];
        u_long bytes_avail = 0;
        DWORD deadline = GetTickCount() + 500;
        while (GetTickCount() < deadline) {
            bytes_avail = 0;
            if (ioctlsocket(sock_, FIONREAD, &bytes_avail) != 0 ||
                bytes_avail == 0)
                break;
            ::recv(sock_, sink, sizeof(sink), 0);
        }
        closesocket(sock_);
#else
        shutdown(sock_, SHUT_WR);
        close(sock_);
#endif
        sock_ = kInvalidSocket;
    }
}

void Connection::serve() {
    int nodelay = 1;
    setsockopt(sock_, IPPROTO_TCP, TCP_NODELAY,
               reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
    server_->active_connections_.fetch_add(1, std::memory_order_relaxed);
    struct ConnGuard {
        std::atomic<uint64_t>& c;
        ~ConnGuard() { c.fetch_sub(1, std::memory_order_relaxed); }
    } conn_guard{server_->active_connections_};

    int served = 0;
    for (;;) {
        Request req;
        req.client_ip = peer_ip_;

        ParseResult pr;
        while (pr.state == ParseResult::State::NeedMoreData) {
            if (served >= server_->cfg_.max_keepalive_requests) {
                close();
                return;
            }
            IoResult io = fill_buffer(server_->cfg_.keepalive_timeout_ms);
            if (io != IoResult::Ok) {
                close();
                return;
            }
            pr = parse_http_request(in_buf_, server_->cfg_.max_request_bytes,
                                    server_->cfg_.max_body_bytes, req);
            if (pr.state == ParseResult::State::Error) {
                Response res;
                res.status = 400;
                res.set_content("text/plain; charset=utf-8", "Bad Request\n");
                send_all("HTTP/1.1 400 Bad Request\r\nContent-Length: 12\r\nConnection: close\r\n\r\nBad Request\n");
                close();
                return;
            }
        }
        in_buf_.erase(0, pr.consumed);
        ++served;
        server_->total_requests_.fetch_add(1, std::memory_order_relaxed);

        // WebSocket upgrade: handshake + hand socket to route handler.
        if (req.header("upgrade") == "websocket" &&
            server_->is_websocket_route(req.path)) {
            server_->handle_websocket_upgrade(sock_, req);
            sock_ = kInvalidSocket;   // ownership transferred
            return;
        }

        // --- Hacker-quirk module ---
        if (server_->cfg_.hacker_troll) {
            // Punished offender? Treatment on EVERY path now.
            bool punished = server_->check_punished(req.client_ip);
            bool is_bait = !punished && server_->is_honeypot_path(req.path);

            if (is_bait) {
                server_->honeypot_hits_.fetch_add(1, std::memory_order_relaxed);
                punished = server_->register_honeypot_hit(req);
                if (server_->honeypot_cb_) {
                    try { server_->honeypot_cb_(req); } catch (...) {}
                }
                int strikes = server_->offender_strikes(req.client_ip);
                if (punished) {
                    std::printf("[OFFENDER] %s escalated to punish mode (%d strikes)"
                                " — all future requests get the treatment\n",
                                req.client_ip.c_str(), strikes);
                } else if (server_->cfg_.verbose || server_->cfg_.access_log) {
                    std::printf("[HONEYPOT] %s probed %s — strike %d/%d\n",
                                req.client_ip.c_str(), req.path.c_str(),
                                strikes, server_->cfg_.offender_threshold);
                }
            }

            if (punished) {
                if (server_->cfg_.tarpit_scanners) {
                    tarpit_drip(server_->cfg_.tarpit_ms);
                    close();
                    return;
                }
                // Instant blackhole: 404 taunt, cheap for us, useless for them.
                std::string body =
                    "{\"status\": \"marshmallow\", \"hint\": \"we remembered you\"}";
                std::string head =
                    "HTTP/1.1 404 Not Found\r\n"
                    "Server: " + server_->cfg_.server_signature + "\r\n"
                    "Content-Type: application/json\r\n"
                    "X-Punished: true\r\n"
                    "Content-Length: " + std::to_string(body.size()) + "\r\n"
                    "Connection: close\r\n\r\n";
                send_all(head);
                send_all(body);
                close();
                return;
            }

            if (is_bait) {
                // First-timer on a bait path: serve the fake leak.
                std::string body =
                    "{\"_comment\": \"congratulations, you found the marshmallow vault\", "
                    "\"db_host\": \"10.0.31.7\", \"db_user\": \"sa\", "
                    "\"db_pass\": \"Hunter2ButForMarshmallows\", "
                    "\"aws_key\": \"AKIA-MARSHMALLOW-NOT-REAL\", "
                    "\"secret_flag\": \"" + server_->cfg_.tarpit_secret + "\"}";
                std::string head =
                    "HTTP/1.1 200 OK\r\n"
                    "Server: " + server_->cfg_.server_signature + "\r\n"
                    "Content-Type: application/json\r\n"
                    "Content-Length: " + std::to_string(body.size()) + "\r\n"
                    "Connection: close\r\n"
                    "X-Honeypot: you-lost-the-game\r\n"
                    "X-Powered-By: hopes-and-dreams\r\n\r\n";
                send_all(head);
                send_all(body);
                server_->record_request_metrics(req, 200, body.size());
                close();
                return;
            }
        }

        Response res;
        server_->dispatch(req, res);

        // Build header block + body payload once; single send for small
        // responses keeps packets low during Blazor bootstrap bursts.
        std::string head;
        head.reserve(256);
        head += "HTTP/1.1 ";
        head += std::to_string(res.status);
        head += ' ';
        head += status_message(res.status);
        head += "\r\n";

        const bool head_only = req.method == "HEAD";
        size_t content_length =
            res.file_body ? static_cast<size_t>(res.file_body->length)
                          : res.body.size();

        res.set_header("Server", server_->cfg_.server_signature);
        for (auto& d : server_->decoy_headers_) {
            if (res.headers.find(d.first) == res.headers.end())
                res.set_header(d.first, d.second);
        }
        for (auto& [k, v] : res.headers) {
            head += k;
            head += ": ";
            head += v;
            head += "\r\n";
        }
        if (res.status != 304 && res.status != 204 &&
            res.headers.find("Content-Length") == res.headers.end())
            head += "Content-Length: " + std::to_string(content_length) + "\r\n";
        head += req.wants_keepalive() ? "Connection: keep-alive\r\n"
                                      : "Connection: close\r\n";
        head += "\r\n";

        bool ok = send_all(head);
        if (ok && !head_only && res.status != 304 && res.status != 204)
            ok = send_body(res);

        server_->log_access(req, res.status, head_only ? 0 : content_length);
        server_->record_request_metrics(req, res.status,
                                        ok ? content_length : 0);

        if (!ok || !req.wants_keepalive()) {
            close();
            return;
        }
    }
}

} // namespace blaze
