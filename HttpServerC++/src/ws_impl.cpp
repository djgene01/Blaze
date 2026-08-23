// ws_impl.cpp — RFC 6455 WebSocket helpers: SHA-1 handshake, Base64,
// frame codec. Zero external dependencies.

#include "http_server.hpp"

#include <cstring>

namespace blaze {

// ---------------------------------------------------------------------------
// SHA-1 (RFC 3174) — compact, well-known public-domain formulation.
// ---------------------------------------------------------------------------

namespace detail {

namespace sha1 {

struct Ctx {
    uint32_t h[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
    uint64_t len = 0;
    uint8_t buf[64] = {};
    size_t buf_len = 0;
};

inline uint32_t rol(uint32_t v, int b) { return (v << b) | (v >> (32 - b)); }

static void block(Ctx& c, const uint8_t* p) {
    uint32_t w[80];
    for (int i = 0; i < 16; ++i)
        w[i] = (uint32_t(p[i*4]) << 24) | (uint32_t(p[i*4+1]) << 16) |
               (uint32_t(p[i*4+2]) << 8) | uint32_t(p[i*4+3]);
    for (int i = 16; i < 80; ++i)
        w[i] = rol(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);

    uint32_t a = c.h[0], b = c.h[1], cc = c.h[2], d = c.h[3], e = c.h[4];
    for (int i = 0; i < 80; ++i) {
        uint32_t k, f;
        if (i < 20)      { k = 0x5A827999; f = (b & cc) | ((~b) & d); }
        else if (i < 40) { k = 0x6ED9EBA1; f = b ^ cc ^ d; }
        else if (i < 60) { k = 0x8F1BBCDC; f = (b & cc) | (b & d) | (cc & d); }
        else             { k = 0xCA62C1D6; f = b ^ cc ^ d; }
        uint32_t temp = rol(a, 5) + f + e + k + w[i];
        e = d; d = cc; cc = rol(b, 30); b = a; a = temp;
    }
    c.h[0] += a; c.h[1] += b; c.h[2] += cc; c.h[3] += d; c.h[4] += e;
}

} // namespace sha1

std::string sha1_hex_raw(const std::string& msg) {
    sha1::Ctx c;
    std::string data = msg;
    uint64_t bits = uint64_t(msg.size()) * 8;
    data.push_back(char(0x80));
    while (data.size() % 64 != 56) data.push_back(char(0));
    for (int s = 56; s >= 0; s -= 8) data.push_back(char((bits >> s) & 0xFF));

    for (size_t off = 0; off < data.size(); off += 64)
        sha1::block(c, reinterpret_cast<const uint8_t*>(data.data()) + off);

    std::string out(20, char(0));
    for (int j = 0; j < 5; ++j)
        for (int s = 24; s >= 0; s -= 8)
            out[size_t(j)*4 + (24-s)/8] = char((c.h[j] >> s) & 0xFF);
    return out;
}

std::string base64_encode(std::string_view in) {
    static const char* tbl =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((in.size() + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= in.size()) {
        uint32_t v = (uint8_t(in[i]) << 16) | (uint8_t(in[i+1]) << 8) | uint8_t(in[i+2]);
        out.push_back(tbl[(v >> 18) & 63]);
        out.push_back(tbl[(v >> 12) & 63]);
        out.push_back(tbl[(v >> 6) & 63]);
        out.push_back(tbl[v & 63]);
        i += 3;
    }
    if (in.size() - i == 1) {
        uint32_t v = uint8_t(in[i]) << 16;
        out.push_back(tbl[(v >> 18) & 63]);
        out.push_back(tbl[(v >> 12) & 63]);
        out += "==";
    } else if (in.size() - i == 2) {
        uint32_t v = (uint8_t(in[i]) << 16) | (uint8_t(in[i+1]) << 8);
        out.push_back(tbl[(v >> 18) & 63]);
        out.push_back(tbl[(v >> 12) & 63]);
        out.push_back(tbl[(v >> 6) & 63]);
        out += "=";
    }
    return out;
}

} // namespace detail

// ---------------------------------------------------------------------------
// Frames
// ---------------------------------------------------------------------------

namespace ws {

std::string accept_key(const std::string& sec_key) {
    static const char* kMagic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    return detail::base64_encode(detail::sha1_hex_raw(sec_key + kMagic));
}

std::string encode_frame(uint8_t opcode, std::string_view payload, bool fin) {
    std::string out;
    out.reserve(payload.size() + 10);
    out.push_back(char((fin ? 0x80 : 0x00) | (opcode & 0x0F)));
    if (payload.size() < 126) {
        out.push_back(char(payload.size()));
    } else if (payload.size() <= 0xFFFF) {
        out.push_back(char(126));
        out.push_back(char((payload.size() >> 8) & 0xFF));
        out.push_back(char(payload.size() & 0xFF));
    } else {
        out.push_back(char(127));
        for (int s = 56; s >= 0; s -= 8)
            out.push_back(char((payload.size() >> s) & 0xFF));
    }
    out.append(payload);
    return out;
}

Decoded decode_frames(std::string_view buf) {
    Decoded d;
    size_t pos = 0;
    Frame cur;
    std::string message;   // accumulates continuation payloads per message

    auto read_len = [&](size_t& pos_, uint64_t& len, bool masked) -> bool {
        uint8_t b1 = uint8_t(buf[pos_++]);
        if (b1 == 126) {
            if (pos_ + 2 > buf.size()) return false;
            len = (uint8_t(buf[pos_]) << 8) | uint8_t(buf[pos_+1]);
            pos_ += 2;
        } else if (b1 == 127) {
            if (pos_ + 8 > buf.size()) return false;
            len = 0;
            for (int i = 0; i < 8; ++i) len = (len << 8) | uint8_t(buf[pos_+i]);
            pos_ += 8;
        } else len = b1;
        if (masked) pos_ += 4;   // skip mask key; we unmask inline below
        return true;
    };

    // Simplification: handle one frame at a time, unmasking server-side.
    while (pos < buf.size()) {
        if (pos + 2 > buf.size()) { d.need_more = true; break; }
        bool fin = (buf[pos] & 0x80) != 0;
        uint8_t opcode = buf[pos] & 0x0F;
        bool masked = (buf[pos+1] & 0x80) != 0;
        uint64_t len = 0;
        size_t hdr = pos + 2;
        uint8_t lb = buf[pos+1] & 0x7F;
        if (lb == 126) {
            if (hdr + 2 > buf.size()) { d.need_more = true; break; }
            len = (uint8_t(buf[hdr]) << 8) | uint8_t(buf[hdr+1]);
            hdr += 2;
        } else if (lb == 127) {
            if (hdr + 8 > buf.size()) { d.need_more = true; break; }
            for (int i = 0; i < 8; ++i) len = (len << 8) | uint8_t(buf[hdr+i]);
            hdr += 8;
        } else len = lb;
        size_t mask_off = 0;
        if (masked) { mask_off = hdr; hdr += 4; }
        if (hdr + len > buf.size()) { d.need_more = true; break; }

        Frame f;
        f.fin = fin;
        f.opcode = opcode;
        f.payload.assign(buf.substr(hdr, len));
        if (masked) {
            uint8_t mk[4];
            for (int i = 0; i < 4; ++i) mk[i] = uint8_t(buf[mask_off + i]);
            for (size_t i = 0; i < f.payload.size(); ++i)
                f.payload[i] = char(uint8_t(f.payload[i]) ^ mk[i % 4]);
        }
        pos = hdr + len;
        d.frames.push_back(std::move(f));
    }
    d.consumed = pos;
    return d;
}

} // namespace ws

} // namespace blaze
