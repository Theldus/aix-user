/**
 * aix-user: a public-domain PoC/attempt to run 32-bit AIX binaries
 * on Linux via Unicorn, same idea as 'qemu-user', but for AIX+PPC
 * Made by Theldus, 2025-2026
 */

#include <sys/socket.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include "aix_socket.h"

/* Generic routines for socket syscalls:
 * This file contains many useful functions intended to be
 * used throughout the many other network-related syscalls
 * files.
 */

/**
 *
 */
int aix2linux_addr_family(int family) {
	switch (family) {
		case AIX_AF_UNSPEC: return AF_UNSPEC;
		case AIX_AF_UNIX:   return AF_UNIX;
		case AIX_AF_INET:   return AF_INET;
		case AIX_AF_INET6:  return AF_INET6;
		default:            return -1;
	}
}

/**
 *
 */
int aix2linux_sock_type(int type) {
	switch (type) {
		case AIX_SOCK_STREAM: return SOCK_STREAM;
		case AIX_SOCK_DGRAM:  return SOCK_DGRAM;
		case AIX_SOCK_RAW:    return SOCK_RAW;
		default:              return -1;
	}
}

/**
 *
 */
int linux2aix_sock_type(int type) {
	switch (type) {
		case SOCK_STREAM: return AIX_SOCK_STREAM;
		case SOCK_DGRAM:  return AIX_SOCK_DGRAM;
		case SOCK_RAW:    return AIX_SOCK_RAW;
		default:          return -1;
	}
}

/**
 *
 */
int aix2linux_proto(int protocol) {
	switch (protocol) {
		case AIX_IPPROTO_IP:     return IPPROTO_IP;
		case AIX_IPPROTO_ICMP:   return IPPROTO_ICMP;
		case AIX_IPPROTO_IGMP:   return IPPROTO_IGMP;
		case AIX_IPPROTO_TCP:    return IPPROTO_TCP;
		case AIX_IPPROTO_UDP:    return IPPROTO_UDP;
		case AIX_IPPROTO_IPV6:   return IPPROTO_IPV6;
		case AIX_IPPROTO_ICMPV6: return IPPROTO_ICMPV6;
		case AIX_IPPROTO_RAW:    return IPPROTO_RAW;
		default:                 return -1;
	}
}

/**
 *
 */
int aix2linux_sockopt(int option) {
	switch (option) {
		case AIX_SO_REUSEADDR: return SO_REUSEADDR;
		case AIX_SO_KEEPALIVE: return SO_KEEPALIVE;
		case AIX_SO_REUSEPORT: return SO_REUSEPORT;
		case AIX_SO_SNDBUF:    return SO_SNDBUF;
		case AIX_SO_RCVBUF:    return SO_RCVBUF;
		case AIX_SO_SNDTIMEO:  return SO_SNDTIMEO;
		case AIX_SO_RCVTIMEO:  return SO_RCVTIMEO;
		case AIX_SO_TYPE:      return SO_TYPE;
		default:               return -1;
	}
}
