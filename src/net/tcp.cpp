#include "tcp.hpp"
#include "net.hpp"
#include "udp.hpp"      // ephemeral_port()
#include "../drivers/serial.hpp"

// TCP per RFC 793 (simplified):
//   segment: src_port(2) dst_port(2) seq(4) ack(4) offset/reserved(1)
//            flags(1) window(2) checksum(2) urgent(2) then options + data.
//   Flags: FIN 0x01 SYN 0x02 RST 0x04 PSH 0x08 ACK 0x10 URG 0x20.
//   Handshake: SYN -> SYN+ACK -> ACK; teardown FIN -> ACK/FIN -> ACK.
//   Reliability: go-back-N retransmit of the unacked window with
//   exponential backoff (1s, 2s, 4s, ... max 5 retries -> RST).

namespace Net {
namespace Tcp {

namespace {

constexpr size_t HEADER_SIZE = 20;

constexpr uint8_t FLAG_FIN = 0x01;
constexpr uint8_t FLAG_SYN = 0x02;
constexpr uint8_t FLAG_RST = 0x04;
constexpr uint8_t FLAG_PSH = 0x08;
constexpr uint8_t FLAG_ACK = 0x10;

constexpr uint16_t WINDOW = 2048;
constexpr uint64_t RTO_BASE_MS = 1000;   // initial retransmit timeout
constexpr uint8_t  MAX_RETRIES = 5;
constexpr uint64_t TIME_WAIT_MS = 4000;

Connection table[MAX_CONNECTIONS];
uint64_t   ticks = 0; // ms, advanced by periodic()

// -- helpers ---------------------------------------------------------------

Connection* free_slot() {
    for (size_t i = 0; i < MAX_CONNECTIONS; ++i) {
        if (!table[i].used) return &table[i];
    }
    return nullptr;
}

int slot_index(const Connection* c) {
    return static_cast<int>(c - table);
}

Connection* valid(int index) {
    if (index < 0 || index >= static_cast<int>(MAX_CONNECTIONS)) return nullptr;
    if (!table[index].used) return nullptr;
    return &table[index];
}

// 32-bit wrap-safe comparison (RFC 793 appendix): a < b
bool seq_less(uint32_t a, uint32_t b) {
    typedef long int32_t_; // avoid pulling <cstdint> in freestanding mode
    return static_cast<int32_t_>(a - b) < 0;
}

// -- checksum --------------------------------------------------------------

uint16_t segment_checksum(uint32_t src_ip, uint32_t dst_ip,
                          const uint8_t* seg, size_t len) {
    uint8_t pseudo[12 + BUFFER_SIZE + HEADER_SIZE];
    if (12 + len > sizeof(pseudo)) return 0;
    write_be32(pseudo + 0, src_ip);
    write_be32(pseudo + 4, dst_ip);
    pseudo[8] = 0;
    pseudo[9] = IPV4_PROTO_TCP;
    write_be16(pseudo + 10, static_cast<uint16_t>(len));
    for (size_t i = 0; i < len; ++i) pseudo[12 + i] = seg[i];
    if ((12 + len) & 1) pseudo[12 + len] = 0;
    return checksum(pseudo, 12 + len);
}

// -- segment transmit ------------------------------------------------------

void send_segment(const Connection& c, uint8_t flags,
                  const uint8_t* payload, size_t payload_len) {
    uint8_t seg[HEADER_SIZE + BUFFER_SIZE];
    if (payload_len > BUFFER_SIZE) payload_len = BUFFER_SIZE;

    uint32_t seq = c.seq_local - c.tx_len; // seq of first unacked byte... but
    // For handshake/FIN segments we send the current seq_local directly;
    // for data segments the caller adjusts. Keep the arithmetic here simple:
    // the caller passes flags without data for control segments, and
    // send_data() below handles data with its own seq bookkeeping.
    if (flags & FLAG_ACK) {
        seq = c.seq_local - (flags & FLAG_FIN ? 0 : 0);
    }
    (void)seq;

    write_be16(seg + 0, c.local_port);
    write_be16(seg + 2, c.remote_port);
    write_be32(seg + 4, c.seq_local);
    write_be32(seg + 8, c.seq_remote);
    seg[12] = static_cast<uint8_t>(HEADER_SIZE / 4) << 4; // data offset 5
    seg[13] = flags;
    write_be16(seg + 14, WINDOW);
    write_be16(seg + 16, 0);
    write_be16(seg + 18, 0);
    for (size_t i = 0; i < payload_len; ++i) seg[HEADER_SIZE + i] = payload[i];

    write_be16(seg + 16,
        segment_checksum(c.remote_ip, ip_address(), seg, HEADER_SIZE + payload_len));

    send_ipv4(c.remote_ip, IPV4_PROTO_TCP, seg, HEADER_SIZE + payload_len);
}

// Send the pending (unacked) window. Used on (re)transmission.
void send_pending(Connection& c) {
    const size_t in_flight = c.tx_len - c.tx_acked;
    if (in_flight == 0) return;
    send_segment(c, FLAG_ACK | FLAG_PSH, c.tx + c.tx_acked, in_flight);
    c.retransmit_at = ticks + (RTO_BASE_MS << c.retries);
}

// -- incoming segments ------------------------------------------------------

void handle_segment(Connection& c, uint8_t flags, uint32_t seq, uint32_t ack,
                    const uint8_t* payload, size_t payload_len) {
    switch (c.state) {
    case State::SynSent:
        if ((flags & (FLAG_SYN | FLAG_ACK)) == (FLAG_SYN | FLAG_ACK) &&
            seq_less(ack, c.seq_local) == false) {
            c.seq_remote = seq + 1;
            c.seq_local = ack;          // our SYN was one byte
            c.state = State::Established;
            send_segment(c, FLAG_ACK, nullptr, 0);
            serial::write_string("tcp: established\n");
        } else if (flags & FLAG_RST) {
            c.state = State::Closed;
            c.used = false;
        }
        break;

    case State::Established: {
        if (flags & FLAG_RST) { c.state = State::Closed; c.used = false; return; }

        if (flags & FLAG_SYN) return;   // duplicate SYN: ignore

        // Process ACK: advance the unacked window.
        if (flags & FLAG_ACK) {
            const uint32_t acked = ack - (c.seq_local - c.tx_len);
            if (acked > 0 && acked <= c.tx_len - c.tx_acked) {
                c.tx_acked += acked;
                c.retries = 0;
                // Compact the tx buffer when everything is acked.
                if (c.tx_acked == c.tx_len) { c.tx_acked = 0; c.tx_len = 0; }
                else if (c.tx_acked > 0) {
                    for (size_t i = 0; i < c.tx_len - c.tx_acked; ++i)
                        c.tx[i] = c.tx[c.tx_acked + i];
                    c.tx_len -= c.tx_acked;
                    c.tx_acked = 0;
                }
                if (c.tx_len - c.tx_acked > 0) send_pending(c);
            }
        }

        // Process data.
        if (payload_len > 0 && seq == c.seq_remote) {
            size_t space = BUFFER_SIZE - c.rx_len;
            if (payload_len > space) payload_len = space;
            for (size_t i = 0; i < payload_len; ++i) c.rx[c.rx_len++] = payload[i];
            c.seq_remote += payload_len;
            send_segment(c, FLAG_ACK, nullptr, 0);
        } else if (payload_len > 0) {
            // Out-of-order/duplicate: re-ACK current expectation.
            send_segment(c, FLAG_ACK, nullptr, 0);
        }

        if (flags & FLAG_FIN) {
            c.seq_remote = seq + 1;
            c.state = State::CloseWait;
            send_segment(c, FLAG_ACK, nullptr, 0);
        }
        break;
    }

    case State::FinWait:
        if (flags & FLAG_ACK) {
            c.seq_local = ack;
            c.state = State::TimeWait;
            send_segment(c, FLAG_ACK, nullptr, 0);
        }
        break;

    case State::LastAck:
        if ((flags & FLAG_ACK) && ack == c.seq_local) {
            c.state = State::Closed;
            c.used = false;
        }
        break;

    case State::CloseWait:
        // Remote is closing; we wait for the app to call close().
        break;

    default:
        break;
    }
}

} // anonymous namespace

// -- public API -------------------------------------------------------------

void init() {
    for (size_t i = 0; i < MAX_CONNECTIONS; ++i) table[i] = Connection{};
    ticks = 0;
    serial::write_string("tcp: initialized\n");
}

int connect(uint32_t dst_ip, uint16_t dst_port) {
    Connection* c = free_slot();
    if (c == nullptr) return -1;

    *c = Connection{};
    c->used = true;
    c->state = State::SynSent;
    c->remote_ip = dst_ip;
    c->remote_port = dst_port;
    c->local_port = Udp::ephemeral_port();
    // Poor-man's ISN: mix the tick counter with the port (RFC 793 wants a
    // clock-based ISN; this is unpredictable enough for a toy stack).
    c->seq_local = static_cast<uint32_t>(ticks) ^ (static_cast<uint32_t>(dst_port) << 16) ^ 0x1A2B3C4Du;
    c->seq_remote = 0;
    c->retransmit_at = ticks + RTO_BASE_MS;
    c->retries = 0;

    send_segment(*c, FLAG_SYN, nullptr, 0);
    // SYN consumes one sequence number.
    c->seq_local += 1;
    return slot_index(c);
}

bool close(int index) {
    Connection* c = valid(index);
    if (c == nullptr) return false;
    if (c->state == State::Established) {
        c->state = State::FinWait;
        send_segment(*c, FLAG_FIN | FLAG_ACK, nullptr, 0);
        c->seq_local += 1;               // FIN consumes a sequence number
        c->retransmit_at = ticks + RTO_BASE_MS;
        return true;
    }
    if (c->state == State::CloseWait) {
        c->state = State::LastAck;
        send_segment(*c, FLAG_FIN | FLAG_ACK, nullptr, 0);
        c->seq_local += 1;
        c->retransmit_at = ticks + RTO_BASE_MS;
        return true;
    }
    // Not established: just release the slot.
    c->used = false;
    c->state = State::Closed;
    return true;
}

bool reset(int index) {
    Connection* c = valid(index);
    if (c == nullptr) return false;
    if (c->state != State::Closed) send_segment(*c, FLAG_RST, nullptr, 0);
    c->used = false;
    c->state = State::Closed;
    return true;
}

size_t send(int index, const uint8_t* data, size_t len) {
    Connection* c = valid(index);
    if (c == nullptr || c->state != State::Established) return 0;
    if (data == nullptr || len == 0) return 0;

    const size_t space = BUFFER_SIZE - c->tx_len;
    size_t n = len < space ? len : space;
    for (size_t i = 0; i < n; ++i) c->tx[c->tx_len + i] = data[i];
    c->tx_len += n;

    // Put the new bytes on the wire (whole unacked window, go-back-N).
    send_pending(*c);
    return n;
}

size_t receive(int index, uint8_t* out, size_t len) {
    Connection* c = valid(index);
    if (c == nullptr || out == nullptr || len == 0) return 0;
    const size_t n = len < c->rx_len ? len : c->rx_len;
    for (size_t i = 0; i < n; ++i) out[i] = c->rx[i];
    for (size_t i = n; i < c->rx_len; ++i) c->rx[i - n] = c->rx[i];
    c->rx_len -= n;
    return n;
}

bool status(int index, State& out_state, size_t& out_pending_rx) {
    const Connection* c = valid(index);
    if (c == nullptr) return false;
    out_state = c->state;
    out_pending_rx = c->rx_len;
    return true;
}

void on_packet(uint32_t src_ip, uint32_t, const uint8_t* data, size_t len) {
    if (data == nullptr || len < HEADER_SIZE) return;

    const uint16_t dst_port = read_be16(data + 2);

    Connection* c = nullptr;
    for (size_t i = 0; i < MAX_CONNECTIONS; ++i) {
        if (table[i].used &&
            table[i].local_port == dst_port &&
            table[i].remote_ip == src_ip &&
            table[i].remote_port == read_be16(data + 0)) {
            c = &table[i];
            break;
        }
    }
    // SYN to a port with no connection: reset (no listen() support yet).
    if (c == nullptr) {
        if (data[13] & FLAG_SYN) {
            // Best-effort RST: synthesize a minimal reply.
            uint8_t seg[HEADER_SIZE];
            write_be16(seg + 0, dst_port);
            write_be16(seg + 2, read_be16(data + 0));
            write_be32(seg + 4, 0);
            write_be32(seg + 8, read_be32(data + 4) + 1);
            seg[12] = (HEADER_SIZE / 4) << 4;
            seg[13] = FLAG_RST | FLAG_ACK;
            write_be16(seg + 14, 0);
            write_be16(seg + 16, 0);
            write_be16(seg + 18, 0);
            write_be16(seg + 16,
                segment_checksum(src_ip, ip_address(), seg, HEADER_SIZE));
            send_ipv4(src_ip, IPV4_PROTO_TCP, seg, HEADER_SIZE);
        }
        return;
    }

    const uint8_t flags = data[13];
    const uint32_t seq = read_be32(data + 4);
    const uint32_t ack = read_be32(data + 8);
    const size_t data_offset = static_cast<size_t>(data[12] >> 4) * 4;
    if (data_offset < HEADER_SIZE || len < data_offset) return;

    // Verify checksum (pseudo header includes src/dst as seen on the wire).
    const uint16_t wire_sum = read_be16(data + 16);
    if (wire_sum != 0) {
        uint8_t copy[HEADER_SIZE + BUFFER_SIZE];
        if (len > sizeof(copy)) return;
        for (size_t i = 0; i < len; ++i) copy[i] = data[i];
        write_be16(copy + 16, 0);
        if (segment_checksum(src_ip, ip_address(), copy, len) != wire_sum) return;
    }

    handle_segment(*c, flags, seq, ack,
                   data + data_offset, len - data_offset);
}

void periodic() {
    ++ticks;
    for (size_t i = 0; i < MAX_CONNECTIONS; ++i) {
        Connection& c = table[i];
        if (!c.used) continue;

        if (c.state == State::TimeWait && ticks > c.retransmit_at + TIME_WAIT_MS) {
            c.state = State::Closed;
            c.used = false;
            continue;
        }
        if (c.state == State::Closed) { c.used = false; continue; }

        // Retransmit on deadline (SYN, data, FIN alike).
        const bool in_flight =
            (c.tx_len > c.tx_acked) || c.state == State::SynSent ||
            c.state == State::FinWait || c.state == State::LastAck;
        if (in_flight && ticks >= c.retransmit_at) {
            if (c.retries >= MAX_RETRIES) {
                serial::write_string("tcp: giving up, resetting\n");
                if (c.state != State::SynSent) send_segment(c, FLAG_RST, nullptr, 0);
                c.state = State::Closed;
                c.used = false;
                continue;
            }
            ++c.retries;
            if (c.state == State::SynSent) {
                send_segment(c, FLAG_SYN, nullptr, 0);
            } else if (c.tx_len > c.tx_acked) {
                send_pending(c);
            } else {
                // FIN retransmit.
                send_segment(c, FLAG_FIN | FLAG_ACK, nullptr, 0);
            }
            c.retransmit_at = ticks + (RTO_BASE_MS << c.retries);
        }
    }
}

} // namespace Tcp
} // namespace Net
