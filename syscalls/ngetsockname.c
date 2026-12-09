/**
 * aix-user: a public-domain PoC/attempt to run 32-bit AIX binaries
 * on Linux via Unicorn, same idea as 'qemu-user', but for AIX+PPC
 * Made by Theldus, 2025-2026
 */

#include "aix_socket.h"
#include "syscalls.h"
#include "unix.h"
#include "aix_errno.h"
#include "mm.h"

/**
 * @brief AIX's ngetsockname(2) syscall
 *
 * Despite the name, this is pretty much equivalent to the POSIX
 * getsockname.
 *
 * AIX calling convention:
 *   r3 = sock fd
 *   r4 = sock addr     (struct sock addr *)
 *   r5 = addr len ptr  (socklen_t *)
 *
 * Return value (in r3):
 *   Returns 0 if success, -1 otherwise (errno set).
 *
 * Note: Yes, for someone reading this, this is almost a
 * copy&paste of accept1, they're very similar =).
 */
int aix_ngetsockname(uc_engine *uc)
{
	int ret       = -1;
	u8  *sockaddr = NULL;
	u32 *addrlen  = NULL;
	s32 a_sockfd   = read_1st_arg();
	u32 a_sockaddr = read_2nd_arg();
	u32 a_addrlen  = read_3rd_arg();
	struct sockaddr_storage l_addr;
	socklen_t l_len;

	if (a_sockfd < 0) {
		unix_set_errno(AIX_EBADF);
		goto out;
	}
	if (!a_sockaddr || !(sockaddr = mm_vm2host(a_sockaddr)) ||
	    !a_addrlen  || !(addrlen  = mm_vm2host(a_addrlen))) {
		unix_set_errno(AIX_EFAULT);
		goto out;
	}

	l_len = sizeof l_addr;
	ret   = getsockname(a_sockfd, (struct sockaddr *)&l_addr, &l_len);
	if (ret < 0) {
		unix_set_conv_errno(errno);
		goto out;
	}

	/* Convert the family if IPv4 or v6, fail if anything else. */
	if (l_addr.ss_family == AF_INET)
		linux2aix_sockaddr_in4(sockaddr,
			(struct sockaddr_in *)&l_addr, addrlen);
	else if (l_addr.ss_family == AF_INET6)
		linux2aix_sockaddr_in6(sockaddr,
			(struct sockaddr_in6 *)&l_addr, addrlen);

	/* Returning EAFNOTSUPPORT here. */
	else {
		ret = -1;
		unix_set_errno(AIX_EAFNOSUPPORT);
		goto out;
	}

out:
	TRACE("ngetsockname", "%d, 0x%x, 0x%x", a_sockfd, a_sockaddr, a_addrlen);
	return ret;
}
