#ifndef NET_DNS_HPP
#define NET_DNS_HPP

// Minimal DNS client (RFC 1035): build an A-record query over UDP/53,
// parse the response, return the first A record. One outstanding query at
// a time (the kernel loop is single-threaded anyway).

#include "../types.hpp"

namespace Net {
namespace Dns {

constexpr size_t MAX_NAME = 256;
constexpr uint16_t PORT_DNS = 53;

void init();

// Start resolving `name` (e.g. "example.com", labels dot-separated) to an
// IPv4 address using the configured DNS server (net.cpp). Returns false if
// the name is malformed or the stack has no DNS server / no connection.
bool query(const char* name, uint16_t id);

// Outcome of the most recent query.
enum class Result : uint8_t { None, Pending, Ok, Failed, Timeout };

Result poll_result();            // current status of the last query()
uint32_t resolved_ip();          // valid when poll_result() == Ok
uint16_t current_id();           // transaction id of the last query

// True if `name` parses into DNS label encoding within `out`.
bool encode_name(const char* name, uint8_t* out, size_t capacity,
                 size_t& out_len);

// Feed one DNS response (called by the UDP layer on port 53).
void on_response(uint32_t src_ip, uint16_t src_port,
                 const uint8_t* data, size_t len, void* user);

// Expire the outstanding query after ~5 s without a response; call ~1/ms.
void periodic();

} // namespace Dns
} // namespace Net

#endif
