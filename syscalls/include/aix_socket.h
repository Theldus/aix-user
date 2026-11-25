/**
 * aix-user: a public-domain PoC/attempt to run 32-bit AIX binaries
 * on Linux via Unicorn, same idea as 'qemu-user', but for AIX+PPC
 * Made by Theldus, 2025-2026
 */

#ifndef AIX_SOCKET_H
#define AIX_SOCKET_H

/* Address families. */
#define AIX_AF_UNSPEC 0  /* Unspecified.    */
#define AIX_AF_UNIX   1  /* Pipes, and etc. */
#define AIX_AF_LOCAL  AIX_AF_UNIX
#define AIX_AF_INET   2  /* IPv4.           */
#define AIX_AF_INET6  6  /* IPv6.           */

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

int aix2linux_addr_family(int family);
int aix2linux_sock_type(int type);
int linux2aix_sock_type(int type);
int aix2linux_proto(int protocol);
int aix2linux_sockopt(int option);

#endif /* AIX_SOCKET_H */
