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
 * @brief AIX's _enrecvfrom(2) syscall
 *
 * _enrecvfrom(2) syscall is spiritually equivalent to the recvfrom(2)
 * syscall, but also allows the user to specify a 'Sensitivity Level',
 * which I have no idea what this means, so I'm ignoring it.
 *
 * (This is basically a mixture of _erecv + accept1)
 *
 * AIX calling convention:
 *   r3 = sock fd
 *   r4 = message buffer
 *   r5 = message size
 *   r6 = flags
 *   r7 = struct sockaddr *from
 *   r8 = addr len
 *   r9 = sensitivity level (sec_labels_t *label), ignored
 *
 * Return value (in r3):
 *   Returns 0 if success, -1 otherwise (errno set).
 *
 * Note: For more info, see 'man enrecvfrom' on AIX.
 */
int aix__enrecvfrom(uc_engine *uc)
{
	int ret        = -1;
	u8  *sockaddr  = NULL;
	u8  *msgbuf    = NULL;
	u32 *addrlen   = NULL;
	int l_flags    = 0;
	s32 a_sockfd   = read_1st_arg();
	u32 a_msgbuf   = read_2nd_arg();
	u32 a_msglen   = read_3rd_arg();
	s32 a_flags    = read_4th_arg();
	u32 a_sockaddr = read_5th_arg();
	u32 a_addrlen  = read_6th_arg();
	u32 a_lbl      = read_7th_arg();
	struct sockaddr_storage l_addr;
	socklen_t l_len;

	if (a_sockfd < 0) {
		unix_set_errno(AIX_EBADF);
		goto out;
	}

	if (!a_msgbuf || !(msgbuf = mm_vm2host(a_msgbuf))) {
		unix_set_errno(AIX_EFAULT);
		goto out;
	}

	if (a_flags & AIX_MSG_OOB)     l_flags |= MSG_OOB;
	if (a_flags & AIX_MSG_PEEK)    l_flags |= MSG_PEEK;
	if (a_flags & AIX_MSG_WAITALL) l_flags |= MSG_WAITALL;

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
	ret   = recvfrom(a_sockfd, msgbuf, a_msglen, l_flags,
		(struct sockaddr *)&l_addr, &l_len);

	if (ret < 0) {
		unix_set_conv_errno(errno);
		goto out;
	}

	/* Check & convert the family if IPv4 or v6. */
	if (a_sockaddr) {
		if (l_addr.ss_family == AF_INET) {
			linux2aix_sockaddr_in4(sockaddr,
				(struct sockaddr_in *)&l_addr, addrlen);
		}
		else if (l_addr.ss_family == AF_INET6) {
			linux2aix_sockaddr_in6(sockaddr,
				(struct sockaddr_in6 *)&l_addr, addrlen);
		}
		else {
			ret = -1;
			unix_set_errno(AIX_EAFNOSUPPORT);
			goto out;
		}
	}

out:
	TRACE("_enrecvfrom", "%d, %x, %u, %d, 0x%x, 0x%x, 0x%x",
		a_sockfd, a_msgbuf, a_msglen, a_flags, a_sockaddr,
		a_addrlen, a_lbl);
	return ret;
}
