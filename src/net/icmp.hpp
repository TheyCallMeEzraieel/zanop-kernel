#ifndef NET_ICMP_HPP
#define NET_ICMP_HPP

// ICMP (RFC 792) — minimal subset: echo request/reply (ping) plus
// destination-unreachable accounting. Uses the shared IPv4 layer in
// net.cpp for transport.

#include "../types.hpp"

namespace Net {
namespace Icmp {

void init();

// Send an ICMP echo request to `dst_ip` with `sequence` and `payload_len`
// bytes of zero payload (payload_len capped at 1400). Non-blocking.
bool ping(uint32_t dst_ip, uint16_t sequence, size_t payload_len);

// Feed one ICMP payload received by the IPv4 layer (payload after the IP
// header, `src_ip` in host order).
void on_packet(uint32_t src_ip, const uint8_t* data, size_t len);

// Ping statistics.
size_t replies_received();
size_t echo_requests_sent();
size_t echo_requests_received();

} // namespace Icmp
} // namespace Net

#endif
