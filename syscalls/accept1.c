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
 * @brief AIX's accept1(2) syscall
 *
 * More-or-less equivalent to the POSIX accept(2) system call.
 * Contrary to the standard, this one have 5 parameters.
 *
 * AIX calling convention:
 *   r3 = sock fd
 *   r4 = sock addr     (struct sock addr *)
 *   r5 = addr len ptr  (socklen_t *)
 *   r6 = sensitivity level (sec_labels_t *label), ignored
 *   r7 = no idea... also ignored
 *
 * The fourth and fifth parameters are very AIX related and
 * certainly not supported on Linux, so I'm not supporting either.
 *
 * Sadly these extra params are not documented anywhere, so I cannot
 * even state what they do =/.
 *
 * Return value (in r3):
 *   Returns 0 if success, -1 otherwise (errno set).
 */
int aix_accept1(uc_engine *uc)
{
	int ret       = -1;
	u8  *sockaddr = NULL;
	u32 *addrlen  = NULL;
	s32 a_sockfd   = read_1st_arg();
	u32 a_sockaddr = read_2nd_arg();
	u32 a_addrlen  = read_3rd_arg();
	u32 a_lbl      = read_4th_arg();
	u32 a_unknown  = read_5th_arg();
	struct sockaddr_storage l_addr;
	socklen_t l_len;

	if (a_sockfd < 0) {
		unix_set_errno(AIX_EBADF);
		goto out;
	}
	if (a_sockaddr) {
		if (!(sockaddr = mm_vm2host(a_sockaddr)) ||
			!a_addrlen || !(addrlen = mm_vm2host(a_addrlen)) ) {
			unix_set_errno(AIX_EFAULT);
			goto out;
		}
		if (!*addrlen) {
			unix_set_errno(AIX_EINVAL);
			goto out;
		}
	}

	l_len = sizeof l_addr;
	ret   = accept(a_sockfd, (struct sockaddr *)&l_addr, &l_len);
	if (ret < 0) {
		unix_set_conv_errno(errno);
		goto out;
	}

	/*
	 * Check & convert the family if IPv4 or v6, if needed.
	 * (Maybe) I'll add support to AF_UNIX, and others later.
	 */
	if (a_sockaddr) {
		if (l_addr.ss_family == AF_INET) {
			linux2aix_sockaddr_in4(sockaddr,
				(struct sockaddr_in *)&l_addr, addrlen);
		}
		else if (l_addr.ss_family == AF_INET6) {
			linux2aix_sockaddr_in6(sockaddr,
				(struct sockaddr_in6 *)&l_addr, addrlen);
		}
		/* There's actually no error code for family not supported here,
		 * _but_, since I do *not* support all families yet, I _will_
		 * return EAFNOTSUPPORT. */
		else {
			ret = -1;
			unix_set_errno(AIX_EAFNOSUPPORT);
			goto out;
		}
	}
out:
	TRACE("accept1", "%d, 0x%x, 0x%x, 0x%x, %d",
		a_sockfd, a_sockaddr, a_addrlen, a_lbl, a_unknown);
	return ret;
}
