#ifndef NET_DHCP_HPP
#define NET_DHCP_HPP

// DHCP client (RFC 2131, see docs/dhcp.md) — full DORA sequence over UDP:
//   DISCOVER (0.0.0.0 -> 255.255.255.255) -> OFFER -> REQUEST -> ACK
// Parses the critical options: 1 subnet mask, 3 router, 6 DNS, 51 lease.
// On ACK the IPv4 configuration (net.cpp) is applied and a gratuitous ARP
// announcement is emitted.

#include "../types.hpp"

namespace Net {
namespace Dhcp {

enum class State : uint8_t {
    Idle, Discover, Request, Bound, Renewing
};

struct Lease {
    bool     acquired;
    uint32_t ip;          // offered/acked address
    uint32_t netmask;     // option 1
    uint32_t gateway;     // option 3
    uint32_t dns;         // option 6
    uint32_t server_id;   // option 54 (server identifier)
    uint32_t lease_time;  // option 51, seconds
    uint32_t xid;         // transaction id in use
};

void init();

// Kick off (or restart) the DORA sequence. Non-blocking: state advances on
// received packets and in periodic(). Returns immediately.
void request();

const Lease& lease();
State state();

// Drive timeouts/retries; call ~1/ms from the kernel idle loop.
void periodic();

} // namespace Dhcp
} // namespace Net

#endif
