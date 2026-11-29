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
 * @brief AIX's bind(2) syscall
 *
 * Exact equivalent to POSIX's bind(2) system call.
 *
 * AIX cailling convention:
 *   r3 = sock fd
 *   r4 = sock addr (struct sockaddr *)
 *   r5 = addr len  (socklen_t)
 *
 * Interestingly, this is pretty similar, if not identical,
 * to our connext(2) syscall impl, since it uses the same
 * parameters and validations.
 *
 * Return value (in r3):
 *   Returns 0 if success, -1 otherwise (errno set).
 */
int aix_bind(uc_engine *uc)
{
	int ret        = -1;
	u8 *sockaddr   = NULL;
	s32 a_sockfd   = read_1st_arg();
	u32 a_sockaddr = read_2nd_arg();
	u32 a_addrlen  = read_3rd_arg();
	const struct sockaddr *l_addr;
	struct sockaddr_in  l_in4 = {0};
	struct sockaddr_in6 l_in6 = {0};
	socklen_t l_len;

	if (a_sockfd < 0) {
		unix_set_errno(AIX_EBADF);
		goto out;
	}
	if (!(sockaddr = mm_vm2host(a_sockaddr))) {
		unix_set_errno(AIX_EFAULT);
		goto out;
	}

	/*
	 * Check & convert the family if IPv4 or v6
	 * (the only ones I'm supporting for the moment).
	 */
	if (sockaddr[1] == AIX_AF_INET) {
		if (aix2linux_sockaddr_in4(sockaddr, &l_in4, a_addrlen) < 0)
			goto out;
		l_addr = (const struct sockaddr *)&l_in4;
		l_len  = sizeof(l_in4);
	}
	else if (sockaddr[1] == AIX_AF_INET6) {
		if (aix2linux_sockaddr_in6(sockaddr, &l_in6, a_addrlen) < 0)
			goto out;
		l_addr = (const struct sockaddr *)&l_in6;
		l_len  = sizeof(l_in6);
	}
	else {
		unix_set_errno(AIX_EAFNOSUPPORT);
		goto out;
	}

	ret = bind(a_sockfd, l_addr, l_len);
	if (ret < 0) {
		unix_set_conv_errno(errno);
		goto out;
	}

out:
	TRACE("bind", "%d, %x, %d", a_sockfd, a_sockaddr, a_addrlen);
	return ret;
}
