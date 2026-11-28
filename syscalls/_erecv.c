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
 * @brief AIX's _erecv(2) syscall
 *
 * _erecv(2) syscall is spiritually equivalent to the recv(2)
 * syscall, but also allows the user to specify a 'Sensitivity Level',
 * which I have no idea what this means, so I'm ignoring it.
 *
 * AIX cailling convention:
 *   r3 = sock fd
 *   r4 = message buffer
 *   r5 = message length
 *   r6 = flags
 *   r7 = sensitivity level (sec_labels_t *label), ignored
 *
 * Return value (in r3):
 *   Returns 0 if success, -1 otherwise (errno set).
 *
 * Note: For more info, see 'man erecv' on AIX.
 * Also note: this is pretty much identical to the _esend(2),
 *            just the flags that differ a little.
 */
int aix__erecv(uc_engine *uc)
{
	int ret      = -1;
	s32 a_sockfd = read_1st_arg();
	u32 a_msgbuf = read_2nd_arg();
	u32 a_msglen = read_3rd_arg();
	s32 a_flags  = read_4th_arg();
	u32 a_lbl    = read_5th_arg();
	char *msgbuf = NULL;
	int l_flags  = 0;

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

	ret = recv(a_sockfd, msgbuf, a_msglen, l_flags);
	if (ret < 0)
		unix_set_conv_errno(errno);

out:
	TRACE("_erecv", "%d, %x, %u, %d, %u",
		a_sockfd, a_msgbuf, a_msglen, a_flags, a_lbl);
	return ret;
}
