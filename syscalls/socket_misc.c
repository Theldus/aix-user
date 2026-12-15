/**
 * aix-user: a public-domain PoC/attempt to run 32-bit AIX binaries
 * on Linux via Unicorn, same idea as 'qemu-user', but for AIX+PPC
 * Made by Theldus, 2025-2026
 */

#include <poll.h>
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
 * @brief Converts the Linux family to the AIX equivalent.
 * @param family Linux socket family (2 bytes).
 * @return The AIX family, -1 if unknown.
 */
int linux2aix_addr_family(int family) {
	switch (family) {
		case AF_UNSPEC: return AIX_AF_UNSPEC;
		case AF_UNIX:   return AIX_AF_UNIX;
		case AF_INET:   return AIX_AF_INET;
		case AF_INET6:  return AIX_AF_INET6;
		default:        return -1;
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
 * @brief Converts the most common poll events from AIX to Linux.
 * This accepts multiple events at once.
 *
 * @param aevent AIX poll events
 *
 * @return The equivalent Linux poll events.
 *
 * @note This *do not* converts all events, but the most common.
 * So this should be enough for the majority of cases.
 */
u16 aix2linux_pollevnt(u16 aevent) {
	u16 levent = 0;
	if (aevent & AIX_POLLIN)   levent |= POLLIN;
	if (aevent & AIX_POLLOUT)  levent |= POLLOUT;
	if (aevent & AIX_POLLHUP)  levent |= POLLHUP;
	if (aevent & AIX_POLLERR)  levent |= POLLERR;
	if (aevent & AIX_POLLNVAL) levent |= POLLNVAL;
	return levent;
}

/**
 * @brief Converts the most common poll events from Linux to AIX.
 * This accepts multiple events at once.
 *
 * @param levent Linux poll events
 *
 * @return The equivalent AIX poll events.
 *
 * @note This *do not* converts all events, but the most common.
 * So this should be enough for the majority of cases.
 */
u16 linux2aix_pollevnt(u16 levent) {
	u16 aevent = 0;
	if (levent & POLLIN)   aevent |= AIX_POLLIN;
	if (levent & POLLOUT)  aevent |= AIX_POLLOUT;
	if (levent & POLLHUP)  aevent |= AIX_POLLHUP;
	if (levent & POLLERR)  aevent |= AIX_POLLERR;
	if (levent & POLLNVAL) aevent |= AIX_POLLNVAL;
	return aevent;
}

/**
 * @brief Converts the AIX 'sockaddr_in' structure to the Linux equivalent.
 * @param sockaddr (Inp) Buffer pointing to the AIX 'sockaddr_in' structure.
 * @param l_in4    (Out) Linux 'sockaddr_in' structure to be written.
 * @param len      Buffer's length, must be equal or greater then
 *                 struct aix_sockaddr_in.
 * @return Returns 0 if success, -1 if the provided buffer is less than the
 * expected size.
 *
 * Note: INADDR_ANY/_BROADCAST/_NONE/_LOOPBACK: share the same
 * values both on Linux and AIX, and thus, I'm not converting
 * them here.
 */
int aix2linux_sockaddr_in4
(u8 *a_sockaddr, struct sockaddr_in *l_in4, u32 a_len) {
	struct aix_sockaddr_in a_in4;
	if (a_len < sizeof(a_in4)) {
		unix_set_errno(AIX_EINVAL);
		return -1;
	}
	memcpy(&a_in4, a_sockaddr, sizeof(a_in4));
	l_in4->sin_family = (u16) aix2linux_addr_family(a_in4.sin_family);
	l_in4->sin_port   = a_in4.sin_port;
	l_in4->sin_addr.s_addr = a_in4.sin_addr.s_addr;
	return 0;
}

/**
 * @brief Converts the AIX 'sockaddr_in6' structure to the Linux equivalent.
 * @param sockaddr (Inp) Buffer pointing to the AIX 'sockaddr_in6' structure.
 * @param l_in6    (Out) Linux 'sockaddr_in6' structure to be written.
 * @param len      Buffer's length, must be equal or greater then
 *                 struct aix_sockaddr_in6.
 * @return Returns 0 if success, -1 if the provided buffer is less than the
 * expected size.
 */
int aix2linux_sockaddr_in6
(u8 *a_sockaddr, struct sockaddr_in6 *l_in6, u32 a_len) {
	struct aix_sockaddr_in6 a_in6;
	if (a_len < sizeof(a_in6)) {
		unix_set_errno(AIX_EINVAL);
		return -1;
	}
	memcpy(&a_in6, a_sockaddr, sizeof(a_in6));
	l_in6->sin6_family   = (u16) aix2linux_addr_family(a_in6.sin6_family);
	l_in6->sin6_port     = a_in6.sin6_port;          /* big endian. */
	l_in6->sin6_flowinfo = a_in6.sin6_flowinfo;      /* big endian. */
	memcpy(&l_in6->sin6_addr, &a_in6.sin6_addr, 16); /* big endian. */
	l_in6->sin6_scope_id = frombe32(a_in6.sin6_scope_id);
	return 0;
}

/**
 * @brief Converts the Linux 'sockaddr_in' structure to the AIX equivalent.
 * @param a+sockaddr (Out) Buffer pointing to the AIX 'sockaddr_in' structure.
 * @param l_in4      (Inp)  Linux 'sockaddr_in' structure to be read.
 * @param a_len      (I/O) Buffer's length, must be equal or greater then
 *                   struct aix_sockaddr_in.
 * @return Always 0.
 *
 * Note: INADDR_ANY/_BROADCAST/_NONE/_LOOPBACK: share the same
 * values both on Linux and AIX, and thus, I'm not converting
 * them here.
 */
int linux2aix_sockaddr_in4
(u8 *a_sockaddr, struct sockaddr_in *l_in4, u32 *a_len) {
	size_t min;
	struct aix_sockaddr_in a_in4 = {0};
	a_in4.sin_len         = sizeof a_in4;
	a_in4.sin_family      = linux2aix_addr_family(l_in4->sin_family);
	a_in4.sin_port        = l_in4->sin_port;         /* big-endian. */
	a_in4.sin_addr.s_addr = l_in4->sin_addr.s_addr;  /* big-endian. */
	min = (*a_len < sizeof (a_in4)) ? *a_len : sizeof (a_in4);
	memcpy(a_sockaddr, &a_in4, min);
	*a_len = sizeof a_in4;
	return 0;
}

/**
 * @brief Converts the Linux 'sockaddr_in6' structure to the AIX equivalent.
 * @param a_sockaddr (Out) Buffer pointing to the AIX 'sockaddr_in6' structure.
 * @param l_in6      (Inp) Linux 'sockaddr_in6' structure to be read.
 * @param a_len      (I/O) Buffer's length, must be equal or greater then
 *                   struct aix_sockaddr_in6.
 * @return Always 0.
 */
int linux2aix_sockaddr_in6
(u8 *a_sockaddr, struct sockaddr_in6 *l_in6, u32 *a_len) {
	size_t min;
	struct aix_sockaddr_in6 a_in6 = {0};
	a_in6.sin6_len       = sizeof a_in6;
	a_in6.sin6_family    = linux2aix_addr_family(l_in6->sin6_family);
	a_in6.sin6_port      = l_in6->sin6_port;         /* big-endian. */
	a_in6.sin6_flowinfo  = l_in6->sin6_flowinfo;     /* big-endian. */
	memcpy(&a_in6.sin6_addr, &l_in6->sin6_addr, 16); /* big-endian. */
	a_in6.sin6_scope_id  = tobe32(l_in6->sin6_scope_id);
	min = (*a_len < sizeof (a_in6)) ? *a_len : sizeof (a_in6);
	memcpy(a_sockaddr, &a_in6, min);
	*a_len = sizeof a_in6;
	return 0;
}
