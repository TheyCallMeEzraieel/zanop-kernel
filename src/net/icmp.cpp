#include "icmp.hpp"
#include "net.hpp"
#include "../drivers/serial.hpp"

// ICMP per RFC 792:
//   header: type(1) code(1) checksum(2) rest(4)
//   echo:   type 8/0 (request), 0/0 (reply), rest = identifier + sequence
// Replies echo the identifier/sequence and payload back verbatim.

namespace Net {
namespace Icmp {

namespace {

constexpr uint8_t TYPE_ECHO_REPLY    = 0;
constexpr uint8_t TYPE_DEST_UNREACH  = 3;
constexpr uint8_t TYPE_ECHO_REQUEST  = 8;

constexpr size_t HEADER_SIZE = 4;
constexpr size_t ECHO_HEADER_SIZE = 8; // type/code/cksum + id + seq
constexpr uint16_t IDENTIFIER = 0x5A4E; // "ZN"
constexpr size_t MAX_PAYLOAD = 1400;

size_t stat_replies = 0;
size_t stat_sent = 0;
size_t stat_requests = 0;

void send_echo(uint32_t dst_ip, uint8_t type, uint16_t id, uint16_t seq,
               const uint8_t* payload, size_t payload_len) {
    if (payload_len > MAX_PAYLOAD) payload_len = MAX_PAYLOAD;
    uint8_t buf[ECHO_HEADER_SIZE + MAX_PAYLOAD];
    buf[0] = type;
    buf[1] = 0;
    write_be16(buf + 2, 0);        // checksum placeholder
    write_be16(buf + 4, id);
    write_be16(buf + 6, seq);
    for (size_t i = 0; i < payload_len; ++i) buf[ECHO_HEADER_SIZE + i] = payload[i];

    write_be16(buf + 2, Net::checksum(buf, ECHO_HEADER_SIZE + payload_len));
    if (Net::send_ipv4(dst_ip, IPV4_PROTO_ICMP, buf, ECHO_HEADER_SIZE + payload_len)) {
        if (type == TYPE_ECHO_REQUEST) ++stat_sent;
    }
}

} // anonymous namespace

void init() {
    stat_replies = 0;
    stat_sent = 0;
    stat_requests = 0;
    serial::write_string("icmp: initialized\n");
}

bool ping(uint32_t dst_ip, uint16_t sequence, size_t payload_len) {
    const uint8_t zero[8] = {0};
    const uint8_t* p = payload_len ? zero : nullptr;
    if (payload_len > sizeof(zero)) payload_len = sizeof(zero);
    send_echo(dst_ip, TYPE_ECHO_REQUEST, IDENTIFIER, sequence, p, payload_len);
    return true;
}

void on_packet(uint32_t src_ip, const uint8_t* data, size_t len) {
    if (data == nullptr || len < HEADER_SIZE) return;
    if (Net::checksum(data, len) != 0) return; // whole-message checksum

    const uint8_t type = data[0];
    const uint8_t code = data[1];

    switch (type) {
    case TYPE_ECHO_REQUEST: {
        if (len < ECHO_HEADER_SIZE) return;
        ++stat_requests;
        // Reply echoing id/seq/payload (RFC 792: swap src/dst, type 0).
        send_echo(src_ip, TYPE_ECHO_REPLY,
                  read_be16(data + 4), read_be16(data + 6),
                  data + ECHO_HEADER_SIZE, len - ECHO_HEADER_SIZE);
        break;
    }
    case TYPE_ECHO_REPLY:
        if (len < ECHO_HEADER_SIZE) return;
        if (read_be16(data + 4) != IDENTIFIER) return; // not ours
        ++stat_replies;
        break;
    case TYPE_DEST_UNREACH:
        serial::write_string("icmp: destination unreachable, code ");
        serial::write(static_cast<char>('0' + (code & 0x0F)));
        serial::write('\n');
        break;
    default:
        break;
    }
}

size_t replies_received()        { return stat_replies; }
size_t echo_requests_sent()      { return stat_sent; }
size_t echo_requests_received()  { return stat_requests; }

} // namespace Icmp
} // namespace Net
