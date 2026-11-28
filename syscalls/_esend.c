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
 * @brief AIX's _esend(2) syscall
 *
 * _esend(2) syscall is spiritually equivalent to the send(2)
 * syscall, but also allows the user to specify a 'Sensitivity Level'.
 * Of course, I have no idea what this means, so this is simply
 * ignored =), and also, Linux do not supports this either.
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
 * Note: For more info, see 'man esend' on AIX.
 */
int aix__esend(uc_engine *uc)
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

	if (a_flags & AIX_MSG_OOB)       l_flags |= MSG_OOB;
	if (a_flags & AIX_MSG_DONTROUTE) l_flags |= MSG_DONTROUTE;
	if (a_flags & AIX_MSG_NOSIGNAL)  l_flags |= MSG_NOSIGNAL;

	ret = send(a_sockfd, msgbuf, a_msglen, l_flags);
	if (ret < 0)
		unix_set_conv_errno(errno);

out:
	TRACE("_esend", "%d, %x, %u, %d, %u",
		a_sockfd, a_msgbuf, a_msglen, a_flags, a_lbl);
	return ret;
}
