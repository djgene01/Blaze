// http_server_static.hpp — StaticFileHandler (internal, shared by impl TUs).
#pragma once
#include "http_server.hpp"
#include <list>

namespace blaze {

// ---------------------------------------------------------------------------
// StaticFileHandler — safe path resolution, ETag/304, Blazor cache policy,
// precompressed (.br/.gz) negotiation, SPA fallback.
// ---------------------------------------------------------------------------

namespace detail {

inline std::string make_etag(uint64_t size, int64_t mtime) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "\"%llx-%llx\"",
                  static_cast<unsigned long long>(mtime),
                  static_cast<unsigned long long>(size));
    return buf;
}

inline bool looks_binary_by_ext(const std::string& path) {
    static const char* bin_exts[] = {
        ".wasm", ".dll", ".pdb", ".dat", ".blat", ".bin", ".png", ".jpg",
        ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".otf",
        ".eot", ".mp4", ".mp3", ".zip", ".avif", ".xlsx", ".docx"
    };
    size_t dot = path.rfind('.');
    if (dot == std::string::npos) return false;
    std::string ext = path.substr(dot);
    for (const char* b : bin_exts)
        if (ext == b) return true;
    return false;
}

} // namespace detail

// LRU hot-file cache — keeps hot small files (index.html, blazor.boot.js,
// app.css…) in memory so repeat hits skip the filesystem entirely.
class HotCache {
public:
    struct Entry {
        std::string data;
        std::string etag;
        int64_t mtime = 0;
        uint64_t hits = 0;
    };

    struct Counters { uint64_t hits = 0; uint64_t misses = 0; };

    explicit HotCache(size_t max_bytes) : max_bytes_(max_bytes) {}
    Counters counters() const {
        std::lock_guard<std::mutex> lk(mu_);
        return {hits_, misses_};
    }

    // Returns cached copy if present AND still fresh (mtime/size match), else nullopt.
    std::optional<Entry> get(const std::string& key, const FileInfo& fi);
    void put(const std::string& key, Entry&& e);
    size_t bytes() const { return bytes_; }

private:
    void evict();
    size_t max_bytes_;
    uint64_t hits_ = 0;
    uint64_t misses_ = 0;
    size_t bytes_ = 0;
    std::list<std::pair<std::string, Entry>> lru_;   // front = hottest
    std::unordered_map<std::string, decltype(lru_)::iterator> index_;
    mutable std::mutex mu_;
};

class StaticFileHandler {
public:
    explicit StaticFileHandler(const ServerConfig& cfg) : cfg_(cfg), cache_(cfg.hot_cache_bytes) {}

    // Produces a response for GET/HEAD of any URL path. Returns false only if
    // the URL should fall through (never happens today).
    bool handle(Request& req, Response& res);

    HotCache::Counters cache_counters() const { return cache_.counters(); }

private:
    const ServerConfig& cfg_;
    mutable HotCache cache_;

    bool resolve_path(const std::string& url_path, std::string& abs_out) const;
    void apply_cache_headers(const std::string& url_path, Response& res) const;
    void apply_security_headers(Response& res) const;
    bool not_modified(const Request& req, const std::string& etag) const;
    bool try_serve_file(const std::string& abs_path, const std::string& url_path,
                        Request& req, Response& res, bool allow_precompressed) const;
    bool try_range(const Request& req, const std::string& abs_path,
                   uint64_t file_size, Response& res, const std::string& etag) const;
};

// ---------------------------------------------------------------------------
// HotCache
// ---------------------------------------------------------------------------

std::optional<HotCache::Entry> HotCache::get(const std::string& key, const FileInfo& fi) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(key);
    if (it == index_.end()) { misses_++; return std::nullopt; }
    // Move to front (hottest).
    lru_.splice(lru_.begin(), lru_, it->second);
    Entry& e = it->second->second;
    // Validate freshness: same mtime and size means same content for our purposes.
    if (e.mtime != fi.mtime) { misses_++; return std::nullopt; }
    hits_++;
    ++e.hits;
    return e;   // copy out under lock; entries are small
}

void HotCache::put(const std::string& key, Entry&& e) {
    if (e.data.size() > max_bytes_) return;   // never cache oversized
    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(key);
    if (it != index_.end()) {
        bytes_ -= it->second->second.data.size();
        bytes_ += e.data.size();
        it->second->second = std::move(e);
        lru_.splice(lru_.begin(), lru_, it->second);
        return;
    }
    lru_.emplace_front(key, std::move(e));
    index_[key] = lru_.begin();
    bytes_ += lru_.front().second.data.size();
    while (bytes_ > max_bytes_ && !lru_.empty()) evict();
}

void HotCache::evict() {
    bytes_ -= lru_.back().second.data.size();
    index_.erase(lru_.back().first);
    lru_.pop_back();
}

// ---------------------------------------------------------------------------
// Security headers
// ---------------------------------------------------------------------------

// (StaticFileHandler implementations follow)

bool StaticFileHandler::not_modified(const Request& req, const std::string& etag) const {
    auto inm = req.header("if-none-match");
    if (inm.empty()) return false;
    size_t start = 0;
    while (true) {
        size_t comma = inm.find(',', start);
        std::string candidate = inm.substr(
            start, comma == std::string::npos ? std::string::npos : comma - start);
        detail::trim_inplace(candidate);
        if (!candidate.empty() && candidate.size() > 2 &&
            candidate[0] == 'W' && candidate[1] == '/')
            candidate = candidate.substr(2);
        if (candidate == etag || candidate == "*") return true;
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    return false;
}

bool StaticFileHandler::resolve_path(const std::string& url_path,
                                     std::string& abs_out) const {
    if (url_path.empty() || url_path[0] != '/') return false;
    if (url_path.find('\0') != std::string::npos) return false;
    if (url_path.find('\\') != std::string::npos) return false;

    size_t i = 0;
    while (i < url_path.size()) {
        while (i < url_path.size() && url_path[i] == '/') ++i;
        size_t j = i;
        while (j < url_path.size() && url_path[j] != '/') ++j;
        std::string_view seg(url_path.data() + i, j - i);
        if (seg == "..") return false;
        if (seg.size() >= 2 && seg[1] == ':') return false;  // "C:" drive tricks
        if (!seg.empty() && seg[0] == '.') return false;     // hidden/dot segments
        i = j;
    }
#ifdef _WIN32
    abs_out = cfg_.web_root + url_path;
    std::replace(abs_out.begin(), abs_out.end(), '/', '\\');
#else
    abs_out = cfg_.web_root + url_path;
#endif
    return true;
}

void StaticFileHandler::apply_cache_headers(const std::string& url_path,
                                            Response& res) const {
    // Blazor convention: hashed payloads live under /_framework/ and
    // /_content/<pkg>/… — immutable, cache forever. Everything else is
    // revalidated with ETag/304 so HTML updates ship immediately.
    bool immutable_asset =
        url_path.rfind("/_framework/", 0) == 0 ||
        url_path.rfind("/_content/", 0) == 0 ||
        url_path.rfind("/_blazor", 0) == 0 ||
        url_path.rfind("/css/", 0) == 0 && url_path.find(".min.css") != std::string::npos;
    if (immutable_asset)
        res.set_header("Cache-Control", "public, max-age=31536000, immutable");
    else
        res.set_header("Cache-Control", "no-cache");
}

void StaticFileHandler::apply_security_headers(Response& res) const {
    res.set_header("X-Content-Type-Options", "nosniff");
    res.set_header("X-Frame-Options", "DENY");
    res.set_header("Referrer-Policy", "strict-origin-when-cross-origin");
}

bool StaticFileHandler::try_serve_file(const std::string& abs_path,
                                       const std::string& url_path,
                                       Request& req, Response& res,
                                       bool allow_precompressed) const {
    FileInfo fi = stat_file(abs_path);
    if (!fi.ok || fi.is_dir) return false;

    // Precompressed sibling variants (dotnet publish layout: app.wasm.br,
    // app.wasm.gz next to app.wasm).
    std::string served_path = abs_path;
    uint64_t served_size = fi.size;
    std::string content_encoding;
    auto ae = detail::to_lower(req.header("accept-encoding"));
    if (allow_precompressed && cfg_.serve_precompressed &&
        fi.size >= cfg_.min_compress_size) {
        auto try_variant = [&](const char* suffix,
                               const char* encoding) -> bool {
            std::string variant = abs_path + suffix;
            FileInfo c = stat_file(variant);
            if (!c.ok || c.is_dir) return false;
            served_path = variant;
            served_size = c.size;
            content_encoding = encoding;
            return true;
        };
        if (ae.find("br") != std::string::npos && try_variant(".br", "br"))
            ;
        else if (ae.find("gzip") != std::string::npos &&
                 try_variant(".gz", "gzip"))
            ;
    }

    FileHandle fh = open_file_read(served_path);
    if (!fh.valid()) return false;

    std::string etag = detail::make_etag(fi.size, fi.mtime);
    if (cfg_.enable_etag && not_modified(req, etag)) {
        res.status = 304;
        res.body.clear();
        res.file_body.reset();
        res.headers.clear();
        res.set_header("ETag", etag);
        apply_cache_headers(url_path, res);
        return true;
    }

    // Range requests bypass cache & precompression (they target the raw file).
    {
        Response range_res;   // build separately to reuse header-clearing logic
        if (try_range(req, abs_path, fi.size, range_res, etag)) {
            if (range_res.status == 416) { res = std::move(range_res); return true; }
            res = std::move(range_res);
            return true;
        }
    }

    // Hot-cache path: small text-ish assets served straight from memory.
    bool use_cache = cfg_.hot_cache_bytes > 0 && content_encoding.empty() &&
                     fi.size <= 1024 * 1024 && !detail::looks_binary_by_ext(abs_path);
    if (use_cache) {
        if (auto hit = cache_.get(abs_path, fi)) {
            res.status = 200;
            res.headers.clear();
            size_t dot2 = abs_path.rfind('.');
            size_t slash2 = abs_path.find_last_of("/\\");
            std::string ext2 =
                dot2 != std::string::npos && (slash2 == std::string::npos || dot2 > slash2)
                    ? detail::to_lower(std::string_view(abs_path).substr(dot2)) : "";
            res.set_header("Content-Type", mime_for_extension(ext2));
            apply_cache_headers(url_path, res);
            apply_security_headers(res);
            res.set_header("ETag", hit->etag);
            res.set_header("X-Blaze-Cache", "HIT");
            res.body = hit->data;
            return true;
        }
    }

    res.status = 200;
    res.headers.clear();
    std::string ext;
    size_t dot = abs_path.rfind('.');
    size_t slash = abs_path.find_last_of("/\\");
    if (dot != std::string::npos && (slash == std::string::npos || dot > slash))
        ext = detail::to_lower(std::string_view(abs_path).substr(dot));
    res.set_header("Content-Type", mime_for_extension(ext));
    if (!content_encoding.empty())
        res.set_header("Content-Encoding", content_encoding);
    apply_cache_headers(url_path, res);
    apply_security_headers(res);
    res.set_header("ETag", etag);
    res.set_header("Accept-Ranges", "bytes");
    if (use_cache) res.set_header("X-Blaze-Cache", "MISS");

    if (use_cache) {
        // Read once into memory, cache it, serve from the copy.
        std::string data(static_cast<size_t>(fi.size), char(0));
#ifdef _WIN32
        DWORD got = 0;
        ReadFile(fh.handle, data.data(), static_cast<DWORD>(fi.size), &got, nullptr);
#else
        ssize_t got = ::read(fh.fd, data.data(), fi.size);
#endif
        data.resize(static_cast<size_t>(got > 0 ? got : 0));
        HotCache::Entry e;
        e.data = data;
        e.etag = etag;
        e.mtime = fi.mtime;
        cache_.put(abs_path, std::move(e));
        res.file_body.reset();
        res.body = std::move(data);
        return true;
    }

    Response::FileBody fb;
    fb.file = std::move(fh);
    fb.offset = 0;
    fb.length = served_size;
    res.file_body = std::move(fb);
    res.body.clear();
    return true;
}


// ---------------------------------------------------------------------------
// Range (RFC 7233): single byte-range only — `bytes=start-end`, `bytes=N-`,
// `bytes=-suffix`. Multi-range responses are not attempted (browsers don't
// use them for media seeking, which is the actual Blazor/video use case).
// Returns true if a 206 was produced.
// ---------------------------------------------------------------------------

bool StaticFileHandler::try_range(const Request& req, const std::string& abs_path,
                                  uint64_t file_size, Response& res,
                                  const std::string& etag) const {
    if (!cfg_.enable_ranges || file_size == 0) return false;
    auto rh = req.header("range");
    if (rh.rfind("bytes=", 0) != 0) return false;
    std::string spec = rh.substr(6);
    auto dash = spec.find('-');
    if (dash == std::string::npos) return false;

    uint64_t start = 0, end = file_size - 1;
    std::string a = spec.substr(0, dash);
    std::string b = spec.substr(dash + 1);

    if (a.empty()) {           // suffix form: last N bytes
        if (b.empty()) return false;
        uint64_t n = std::strtoull(b.c_str(), nullptr, 10);
        if (n == 0 || n > file_size) n = file_size;
        start = file_size - n;
    } else {
        start = std::strtoull(a.c_str(), nullptr, 10);
        if (!b.empty()) end = std::strtoull(b.c_str(), nullptr, 10);
        if (end >= file_size) end = file_size - 1;
    }
    if (start > end || start >= file_size) {
        // Unsatisfiable.
        res.status = 416;
        res.headers.clear();
        res.set_header("Content-Range", "bytes */" + std::to_string(file_size));
        res.body.clear();
        res.file_body.reset();
        return true;   // handled (as an error)
    }

    FileHandle fh = open_file_read(abs_path);
    if (!fh.valid()) return false;

    uint64_t len = end - start + 1;
    res.status = 206;
    res.headers.clear();
    size_t dot = abs_path.rfind('.');
    size_t slash = abs_path.find_last_of("/\\");
    std::string ext = dot != std::string::npos && (slash == std::string::npos || dot > slash)
        ? detail::to_lower(std::string_view(abs_path).substr(dot)) : "";
    res.set_header("Content-Type", mime_for_extension(ext));
    res.set_header("Content-Range",
                   "bytes " + std::to_string(start) + "-" + std::to_string(end) +
                   "/" + std::to_string(file_size));
    res.set_header("ETag", etag);
    res.set_header("Accept-Ranges", "bytes");
    apply_cache_headers(req.path, res);
    apply_security_headers(res);

    Response::FileBody fb;
    fb.file = std::move(fh);
    fb.offset = start;
    fb.length = len;
    res.file_body = std::move(fb);
    res.body.clear();
    return true;
}

bool StaticFileHandler::handle(Request& req, Response& res) {
    if (req.method != "GET" && req.method != "HEAD") return false;

    std::string url_path = req.path;
    if (url_path == "/") url_path += cfg_.index_document;

    std::string abs_path;
    if (!resolve_path(url_path, abs_path)) {
        res.status = 403;
        res.set_content("text/plain; charset=utf-8", "Forbidden\n");
        return true;
    }

    FileInfo fi = stat_file(abs_path);
    if (fi.ok && fi.is_dir) {
        std::string idx = abs_path +
#ifdef _WIN32
            "\\"
#else
            "/"
#endif
            + cfg_.index_document;
        if (try_serve_file(idx, url_path, req, res, true)) return true;
        res.status = 404;
        res.set_content("text/plain; charset=utf-8", "Not Found\n");
        return true;
    }

    if (try_serve_file(abs_path, url_path, req, res, true)) return true;

    // SPA fallback: unknown extension-less GETs get index.html so deep links
    // like /counter or /fetchdata/42 work with client-side routing.
    if (cfg_.spa_fallback) {
        size_t last_seg = url_path.find_last_of('/');
        std::string last = last_seg == std::string::npos
                               ? url_path
                               : url_path.substr(last_seg + 1);
        bool looks_like_asset =
            !last.empty() && last[0] != '.' &&
            last.find('.') != std::string::npos;
        if (!looks_like_asset) {
            std::string root_idx;
            if (resolve_path("/" + cfg_.index_document, root_idx)) {
                if (try_serve_file(root_idx, "/" + cfg_.index_document, req,
                                   res, /*allow_precompressed=*/false))
                    return true;
            }
        }
    }

    res.status = 404;
    res.set_content("text/plain; charset=utf-8", "Not Found\n");
    return true;
}

} // namespace blaze
