/**
 * aix-user: a public-domain PoC/attempt to run 32-bit AIX binaries
 * on Linux via Unicorn, same idea as 'qemu-user', but for AIX+PPC
 * Made by Theldus, 2025-2026
 */

#ifndef AIX_SOCKET_H
#define AIX_SOCKET_H

#include "util.h"

/* Address families. */
#define AIX_AF_UNSPEC 0  /* Unspecified.    */
#define AIX_AF_UNIX   1  /* Pipes, and etc. */
#define AIX_AF_LOCAL  AIX_AF_UNIX
#define AIX_AF_INET   2  /* IPv4.           */
#define AIX_AF_INET6 24  /* IPv6.           */

/* Socket types. */
#define AIX_SOCK_STREAM 1  /* TCP. */
#define AIX_SOCK_DGRAM  2  /* UDP. */
#define AIX_SOCK_RAW    3  /* Raw sockets. */

/* Protocols. */
#define AIX_IPPROTO_IP     0  /* Dummy IP. */
#define AIX_IPPROTO_ICMP   1
#define AIX_IPPROTO_IGMP   2
#define AIX_IPPROTO_TCP    6
#define AIX_IPPROTO_UDP    17
#define AIX_IPPROTO_IPV6   41
#define AIX_IPPROTO_ICMPV6 58
#define AIX_IPPROTO_RAW    255

/* Level numbers. */
#define AIX_SOL_SOCKET 0xFFFF

/* Socket options. */
#define AIX_SO_REUSEADDR 0x4
#define AIX_SO_KEEPALIVE 0x8
#define AIX_SO_REUSEPORT 0x200
#define AIX_SO_SNDBUF    0x1001
#define AIX_SO_RCVBUF    0x1002
#define AIX_SO_SNDTIMEO  0x1005
#define AIX_SO_RCVTIMEO  0x1006
#define AIX_SO_TYPE      0x1008

/* TCP options. */
#define AIX_TCP_NODELAY    0x1
#define AIX_TCP_NODELAYACK 0x14

/* Transmission flags. */
#define AIX_MSG_OOB       0x1
#define AIX_MSG_PEEK      0x2
#define AIX_MSG_DONTROUTE 0x4
#define AIX_MSG_WAITALL   0x40
#define AIX_MSG_NOSIGNAL  0x100

/* Structures. */
struct aix_sockaddr {
	u8 sa_len;
	u8 sa_family;
	s8 sa_data[14];
};

struct aix_sockaddr_in {
	u8  sin_len;
	u8  sin_family;
	u16 sin_port;
	struct aix_in_addr {
		u32 s_addr;
	} sin_addr;
	u8 sin_zero[8];
};

struct aix_sockaddr_in6 {
	u8  sin6_len;
	u8  sin6_family;
	u16 sin6_port;
	u32 sin6_flowinfo;
	struct aix_in6_addr {
		union {
			u32 u6_addr32[4];
			u16 u6_addr16[8];
			u8  u6_addr8[16];
		} u6_addr;
	} sin6_addr;
	u32 sin6_scope_id;
};

struct aix_sockaddr_storage {
	u8 ss_len;
	u8 ss_family;
	s8  __ss_pad1[6];
	s64 __ss_align;
	s8  __ss_pad2[1265]; /* Yes, it is this big. */
};

/* select(2). */
#define RAMNT 32 /* Amount of fds per row. */
struct aix_fdset {
	u32 fds_bits[2048];
};

static inline void aix_fd_set(int fd, struct aix_fdset *afds) {
	u32 r = frombe32(afds->fds_bits[fd / RAMNT]);
	r |= ((u32)1 << (fd % RAMNT));
	afds->fds_bits[fd / RAMNT] = tobe32(r);
}

static inline void aix_fd_clr(int fd, struct aix_fdset *afds) {
	u32 r = frombe32(afds->fds_bits[fd / RAMNT]);
	r &= ~((u32)1 << (fd % RAMNT));
	afds->fds_bits[fd / RAMNT] = tobe32(r);
}

static inline int aix_fd_isset(int fd, const struct aix_fdset *afds) {
	u32 r = frombe32(afds->fds_bits[fd / RAMNT]);
	return !!(r & ((u32)1 << (fd % RAMNT)));
}

/* poll. */
struct aix_pollfd {
	s32 fd;
	u16 events;
	u16 revents;
};

#define AIX_POLLIN   0x1
#define AIX_POLLOUT  0x2
#define AIX_POLLHUP  0x2000
#define AIX_POLLERR  0x4000
#define AIX_POLLNVAL 0x8000

int aix2linux_addr_family(int family);
int linux2aix_addr_family(int family);
int aix2linux_sock_type(int type);
int linux2aix_sock_type(int type);
int aix2linux_proto(int protocol);
int aix2linux_sockopt(int option);
u16 aix2linux_pollevnt(u16 aevent);
u16 linux2aix_pollevnt(u16 levent);
int aix2linux_sockaddr_in4(u8 *a_sockaddr, struct sockaddr_in  *l_in4,
	u32 a_len);
int aix2linux_sockaddr_in6(u8 *a_sockaddr, struct sockaddr_in6 *l_in6,
	u32 a_len);
int linux2aix_sockaddr_in4(u8 *a_sockaddr, struct sockaddr_in  *l_in4,
	u32 *a_len);
int linux2aix_sockaddr_in6(u8 *a_sockaddr, struct sockaddr_in6 *l_in6,
	u32 *a_len);

#endif /* AIX_SOCKET_H */
