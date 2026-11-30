#ifndef NET_NET_HPP
#define NET_NET_HPP

// Central IPv4/Ethernet layer for the Zanop network stack.
//
// Provides the shared byte-order helpers, the IPv4 header build/parse and
// checksum, and a frame dispatcher (called from the poll loop) that routes
// incoming Ethernet frames: ARP -> arp.cpp, IPv4 -> icmp/udp/tcp per the
// protocol field.
//
// All protocols register through this layer:
//   Ethernet  |-> ARP   (arp.cpp)
//             |-> IPv4  |-> ICMP (icmp.cpp, protocol 1)
//                       |-> UDP  (udp.cpp,  protocol 17) -> DHCP/DNS
//                       |-> TCP  (tcp.cpp,  protocol 6)

#include "../types.hpp"

namespace Net {

constexpr size_t ETH_HEADER_SIZE = 14;
constexpr uint16_t ETHERTYPE_ARP  = 0x0806;
constexpr uint16_t ETHERTYPE_IPV4 = 0x0800;

constexpr uint8_t IPV4_PROTO_ICMP = 1;
constexpr uint8_t IPV4_PROTO_TCP  = 6;
constexpr uint8_t IPV4_PROTO_UDP  = 17;

constexpr uint32_t BROADCAST_IP = 0xFFFFFFFFu;

// -- byte order helpers (big endian on the wire) ----------------------------

inline uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}
inline void write_be16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v & 0xFF);
}
inline uint32_t read_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8)  |
            static_cast<uint32_t>(p[3]);
}
inline void write_be32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[3] = static_cast<uint8_t>(v & 0xFF);
}

// RFC 1071 one's-complement checksum over a byte buffer (even length).
uint16_t checksum(const uint8_t* data, size_t length);

// -- IPv4 config ------------------------------------------------------------

// Values filled in by DHCP once a lease is acquired (dhcp.cpp calls these).
uint32_t ip_address();      // local IP, host order
uint32_t ip_netmask();
uint32_t ip_gateway();
uint32_t ip_dns_server();
bool     ip_configured();   // true after a DHCP ACK

void set_ip_config(uint32_t ip, uint32_t netmask, uint32_t gateway,
                   uint32_t dns);

// -- IPv4 send / receive ----------------------------------------------------

// Send `payload_len` bytes of IPv4 payload to `dst_ip` over protocol
// `proto`. Resolves the destination MAC via ARP; if unresolved the frame is
// dropped (higher layers retry). Returns true on transmit.
bool send_ipv4(uint32_t dst_ip, uint8_t proto,
               const uint8_t* payload, size_t payload_len);

// Dispatch one raw Ethernet frame from the driver poll loop.
void on_frame(const uint8_t* frame, size_t len);

// Tick the whole stack; call roughly once per millisecond from the kernel
// idle loop (drives ARP expiry, DHCP timers, TCP retransmission).
void periodic();

// Drain the NIC receive ring into the stack. Call often (idle loop).
void poll();

void init();

} // namespace Net

#endif
