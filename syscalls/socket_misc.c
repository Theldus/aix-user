/**
 * aix-user: a public-domain PoC/attempt to run 32-bit AIX binaries
 * on Linux via Unicorn, same idea as 'qemu-user', but for AIX+PPC
 * Made by Theldus, 2025-2026
 */

#include <sys/socket.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include "aix_socket.h"
#include "aix_errno.h"
#include "unix.h"

/* Generic routines for socket syscalls:
 * This file contains many useful functions intended to be
 * used throughout the many other network-related syscalls
 * files.
 */

/**
 * @brief Converts the AIX family to the Linux equivalent.
 * @param family AIX socket family (1 byte).
 * @return The Linux family, -1 if unknown.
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
 * @brief Converts the AIX socket type to the Linux equivalent.
 * @param type AIX socket type.
 * @return The Linux socket type, -1 if unknown.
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
 * @brief Converts the Linux socket type to the AIX equivalent.
 * @param type Linux socket type.
 * @return The AIX socket type, -1 if unknown.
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
 * @brief Converts the AIX socket protocol to the Linux equivalent.
 * @param protocol AIX socket protocol.
 * @return The Linux socket protocol, -1 if unknown.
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
 * @brief Converts the AIX socket option to the Linux equivalent.
 * @param option AIX socket option.
 * @return The Linux socket option, -1 if unknown.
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

/**
 * @brief Converts the AIX 'sockaddr_in' structure to the
 * AIX equivalent.
 * @param sockaddr Buffer pointing to the AIX 'sockaddr_in' strucutre.
 * @param in4      Linux 'sockaddr_in' structure to be written.
 * @param len      Buffer's length, must be equal or greater then
 *                 struct aix_sockaddr_in.
 * @return Always 0.
 *
 * Note: INADDR_ANY/_BROADCAST/_NONE/_LOOPBACK: share the same
 * values both on Linux and AIX, and thus, I'm not converting
 * them here.
 */
int aix2linux_sockaddr_in4(u8 *sockaddr, struct sockaddr_in *in4, u32 len) {
	struct aix_sockaddr_in a_in4;
	if (len < sizeof(a_in4)) {
		unix_set_errno(AIX_EINVAL);
		return -1;
	}
	memcpy(&a_in4, sockaddr, sizeof(a_in4));
	in4->sin_family = (u16) aix2linux_addr_family(a_in4.sin_family);
	in4->sin_port   = a_in4.sin_port;
	in4->sin_addr.s_addr = a_in4.sin_addr.s_addr;
	return 0;
}

/**
 * @brief Converts the AIX 'sockaddr_in6' structure to the
 * AIX equivalent.
 * @param sockaddr Buffer pointing to the AIX 'sockaddr_in6' strucutre.
 * @param in6      Linux 'sockaddr_in6' structure to be written.
 * @param len      Buffer's length, must be equal or greater then
 *                 struct aix_sockaddr_in6.
 * @return Always 0.
 */
int aix2linux_sockaddr_in6(u8 *sockaddr, struct sockaddr_in6 *in6, u32 len) {
	struct aix_sockaddr_in6 a_in6;
	if (len < sizeof(a_in6)) {
		unix_set_errno(AIX_EINVAL);
		return -1;
	}
	memcpy(&a_in6, sockaddr, sizeof(a_in6));
	in6->sin6_family   = (u16) aix2linux_addr_family(a_in6.sin6_family);
	in6->sin6_port     = a_in6.sin6_port;          /* big endian. */
	in6->sin6_flowinfo = a_in6.sin6_flowinfo;      /* big endian. */
	memcpy(&in6->sin6_addr, &a_in6.sin6_addr, 16); /* big endian. */
	in6->sin6_scope_id = frombe32(a_in6.sin6_scope_id);
	return 0;
}
