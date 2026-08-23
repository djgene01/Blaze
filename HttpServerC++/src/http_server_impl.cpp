// http_server_impl.cpp — implementation of the blaze module.
// Compiled as a normal translation unit (no include-the-impl gymnastics).

#include "http_server.hpp"

#include <cstdio>
#include <ctime>

namespace blaze {

// ---------------------------------------------------------------------------
// Fixed thread pool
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

// Forward declarations of Server internals used by Connection.
class Server;

// ---------------------------------------------------------------------------
// Connection — one client socket + persistent read buffer. Stays pinned to
// one worker thread for its whole keep-alive lifetime (great cache locality,
// zero cross-thread handoff).
// ---------------------------------------------------------------------------

class Connection {
public:
    Connection(socket_t sock, class Server* server, std::string peer_ip)
        : sock_(sock), server_(server), peer_ip_(std::move(peer_ip)) {}
    ~Connection() { close(); }

    void serve();

private:
    enum class IoResult { Ok, Closed, Timeout, Error };

    socket_t sock_;
    class Server* server_;
    std::string peer_ip_;
    std::string in_buf_;

    IoResult fill_buffer(int timeout_ms);
    bool send_all(std::string_view data);
    bool send_body(const Response& res);
    void close();
};


} // namespace blaze
