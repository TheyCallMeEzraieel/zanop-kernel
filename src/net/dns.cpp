#include "dns.hpp"
#include "net.hpp"
#include "udp.hpp"
#include "../drivers/serial.hpp"

// DNS client per RFC 1035:
//   Query: header(12) QNAME (length-prefixed labels, terminated by 0)
//          QTYPE=A(1) QCLASS=IN(1), sent over UDP to the configured server.
//   Response: same header; name compression pointers (0xC0xx) supported for
//   the answer RRs we walk. We take the first A record.

namespace Net {
namespace Dns {

namespace {

constexpr size_t HEADER_SIZE = 12;
constexpr uint16_t TYPE_A = 1;
constexpr uint16_t CLASS_IN = 1;

struct Query {
    bool     active;
    uint16_t id;
    Result   result;
    uint32_t answer;
    uint16_t local_port;
    // NOTE: no absolute deadline field -- the timeout is a simple ms
    // counter bumped in periodic(), because the stack has no wall clock.
};

Query current = {};

// RFC 1035 4.1.4 message compression decoder. `base` is the start of the
// message; `p` points at a name (labels and/or 0xC0 pointers).
const uint8_t* skip_name(const uint8_t* base, const uint8_t* p,
                         const uint8_t* end) {
    while (p < end) {
        const uint8_t len = *p;
        if (len == 0) return p + 1;
        if ((len & 0xC0) == 0xC0) {
            // Compression pointer: 2 bytes, no further walk here (we only
            // need to SKIP the name, not resolve where it points).
            if (p + 1 >= end) return nullptr;
            return p + 2;
        }
        if (p + 1 + static_cast<size_t>(len) > end) return nullptr; // truncated label
        p += 1 + len;
    }
    return nullptr;
}

void on_response_impl(uint32_t, uint16_t, const uint8_t* data, size_t len, void*) {
    if (!current.active) return;
    if (len < HEADER_SIZE + 4) return;

    const uint16_t id = read_be16(data + 0);
    if (id != current.id) return;

    const uint16_t flags = read_be16(data + 2);
    const uint16_t qd = read_be16(data + 4);
    const uint16_t an = read_be16(data + 6);

    if ((flags & 0x000F) != 0) {  // RCODE != 0
        current.result = Result::Failed;
        current.active = false;
        return;
    }

    const uint8_t* p = data + HEADER_SIZE;
    const uint8_t* end = data + len;

    // Skip the question section.
    for (uint16_t i = 0; i < qd && p != nullptr; ++i) {
        p = skip_name(data, p, end);
        if (p != nullptr && p + 4 <= end) p += 4; else p = nullptr;
    }

    // Walk answers, looking for the first A record.
    for (uint16_t i = 0; i < an && p != nullptr; ++i) {
        p = skip_name(data, p, end);
        if (p == nullptr) break;
        if (p + 10 > end) break;
        const uint16_t type = read_be16(p + 0);
        const uint16_t rdlength = read_be16(p + 8);
        const uint8_t* rdata = p + 10;
        if (rdata + rdlength > end) break;

        if (type == TYPE_A && rdlength == 4) {
            current.answer = read_be32(rdata);
            current.result = Result::Ok;
            current.active = false;
            return;
        }
        p = rdata + rdlength;
    }

    // Either a malformed message or no A record (e.g. CNAME-only, which we
    // don't follow) -- both count as a failed lookup.
    current.result = Result::Failed;
    current.active = false;
}

} // anonymous namespace

void init() {
    current = Query{};
    Udp::bind(PORT_DNS, &on_response_impl, nullptr);
    serial::write_string("dns: initialized\n");
}

bool encode_name(const char* name, uint8_t* out, size_t capacity,
                 size_t& out_len) {
    out_len = 0;
    if (name == nullptr || name[0] == '\0' || capacity < 2) return false;

    size_t label = 0;
    for (size_t i = 0; ; ++i) {
        const char c = name[i];
        if (c == '.' || c == '\0') {
            if (label == 0 || label > 63) return false; // empty/oversized label
            if (out_len + 1 + label + (c == '\0' ? 1 : 0) > capacity) return false;
            out[out_len++] = static_cast<uint8_t>(label);
            for (size_t j = 0; j < label; ++j)
                out[out_len++] = static_cast<uint8_t>(name[i - label + j]);
            label = 0;
            if (c == '\0') { out[out_len++] = 0; return true; }
        } else {
            if (c >= 'a' && c <= 'z') {}         // keep case, DNS is case-insensitive
            else if (c >= 'A' && c <= 'Z') {}    // as-is
            else if ((c >= '0' && c <= '9') || c == '-' || c == '_') {}
            else return false;                   // not a valid hostname byte
            ++label;
        }
    }
}

bool query(const char* name, uint16_t id) {
    if (Net::ip_dns_server() == 0) return false;
    if (current.active) return false;        // one query at a time

    uint8_t name_enc[MAX_NAME];
    size_t name_len = 0;
    if (!encode_name(name, name_enc, sizeof(name_enc), name_len)) return false;

    uint8_t pkt[HEADER_SIZE + MAX_NAME + 4];
    write_be16(pkt + 0, id);
    write_be16(pkt + 2, 0x0100);             // RD=1 (recurse desired)
    write_be16(pkt + 4, 1);                  // QDCOUNT
    write_be16(pkt + 6, 0);                  // ANCOUNT
    write_be16(pkt + 8, 0);                  // NSCOUNT
    write_be16(pkt + 10, 0);                 // ARCOUNT
    for (size_t i = 0; i < name_len; ++i) pkt[HEADER_SIZE + i] = name_enc[i];
    write_be16(pkt + HEADER_SIZE + name_len + 0, TYPE_A);
    write_be16(pkt + HEADER_SIZE + name_len + 2, CLASS_IN);

    const size_t pkt_len = HEADER_SIZE + name_len + 4;

    current.active = true;
    current.id = id;
    current.result = Result::Pending;
    current.answer = 0;
    current.local_port = Udp::ephemeral_port();

    if (!Udp::send(current.local_port, ip_dns_server(), PORT_DNS, pkt, pkt_len)) {
        current.active = false;
        current.result = Result::Failed;
        return false;
    }
    return true;
}

Result poll_result() { return current.result; }
uint32_t resolved_ip() { return current.answer; }
uint16_t current_id() { return current.id; }

void periodic() {
    if (!current.active) return;
    // The poll loop runs every ~1 ms (see Net::periodic).
    static uint64_t elapsed_ms = 0;
    ++elapsed_ms;
    if (elapsed_ms >= 5000) {
        elapsed_ms = 0;
        current.active = false;
        current.result = Result::Timeout;
    }
}

} // namespace Dns
} // namespace Net
