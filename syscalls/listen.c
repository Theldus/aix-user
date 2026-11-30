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
 * @brief AIX's listen(2) syscall
 *
 * Exact equivalent to POSIX's listen(2) system call.
 *
 * AIX calling convention:
 *   r3 = sock fd
 *   r4 = backlog
 *
 * Return value (in r3):
 *   Returns 0 if success, -1 otherwise (errno set).
 */
int aix_listen(uc_engine *uc)
{
	int ret     = -1;
	s32 sockfd  = read_1st_arg();
	s32 backlog = read_2nd_arg();

	if (sockfd < 0) {
		unix_set_errno(AIX_EBADF);
		goto out;
	}
	if (backlog < 0) {
		unix_set_errno(AIX_EINVAL);
		goto out;
	}

	ret = listen(sockfd, backlog);
	if (ret < 0)
		unix_set_conv_errno(errno);
out:
	TRACE("listen", "%d, %d", sockfd, backlog);
	return ret;
}
