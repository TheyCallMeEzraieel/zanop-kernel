#ifndef NET_TCP_HPP
#define NET_TCP_HPP

// TCP (RFC 793) — simplified but real implementation:
//   - full handshake (SYN, SYN+ACK, ACK), FIN teardown, RST abort
//   - one send/receive buffer per connection, simple go-back-N
//     retransmission with exponential backoff (no SACK/window scaling)
//   - a fixed-size connection table (no dynamic allocation)
//
// Data delivered via a polling API: poll the connection for received data,
// write into it with send(). The stack drives retransmits from periodic().

#include "../types.hpp"

namespace Net {
namespace Tcp {

enum class State : uint8_t {
    Closed, Listen, SynSent, SynReceived, Established,
    FinWait, CloseWait, LastAck, Closing, TimeWait
};

constexpr size_t MAX_CONNECTIONS = 8;
constexpr size_t BUFFER_SIZE = 2048;

struct Connection {
    bool      used;
    State     state;
    uint32_t  remote_ip;
    uint16_t  remote_port;
    uint16_t  local_port;
    uint32_t  seq_local;     // next sequence number we send
    uint32_t  seq_remote;    // next sequence number we expect
    uint8_t   tx[BUFFER_SIZE];
    size_t    tx_len;        // unacknowledged bytes buffered
    size_t    tx_acked;      // bytes ACKed by remote (offset into tx)
    uint8_t   rx[BUFFER_SIZE];
    size_t    rx_len;
    uint64_t  retransmit_at; // tick deadline, ms
    uint8_t   retries;
};

void init();

// Open a connection (client). Returns the connection index or -1.
int connect(uint32_t dst_ip, uint16_t dst_port);

// Close gracefully (sends FIN). Returns false if the index is invalid.
bool close(int index);

// Abort with RST.
bool reset(int index);

// Queue up to `len` bytes for transmission. Returns bytes accepted.
size_t send(int index, const uint8_t* data, size_t len);

// Read up to `len` bytes of received data. Returns bytes copied.
size_t receive(int index, uint8_t* out, size_t len);

// Connection state/progress query.
bool status(int index, State& out_state, size_t& out_pending_rx);

// Feed one TCP segment received by the IPv4 layer (src/dst in host order).
void on_packet(uint32_t src_ip, uint32_t dst_ip,
               const uint8_t* data, size_t len);

// Drive retransmission timers; call ~1/ms from the kernel idle loop.
void periodic();

} // namespace Tcp
} // namespace Net

#endif
