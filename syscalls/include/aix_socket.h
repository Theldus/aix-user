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

int aix2linux_addr_family(int family);
int aix2linux_sock_type(int type);
int aix2linux_proto(int protocol);

#endif /* AIX_SOCKET_H */
