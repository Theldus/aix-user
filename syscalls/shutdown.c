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
 * @brief AIX's shutdown(2) syscall
 *
 * shutdown(2) is an exact equivalent to the POSIX shutdown(2)
 * system call, with the same parameters, flags and behavior,
 * so no conversions are needed between AIX <-> Linux.
 *
 * AIX cailling convention:
 *   r3 = sock fd
 *   r4 = how     (whether: SHUT_RD(0), SHUT_WR(1), and SHUT_RDWR(2))
 *
 * Return value (in r3):
 *   Returns 0 if success, -1 otherwise (errno set).
 */
int aix_shutdown(uc_engine *uc)
{
	int ret      = -1;
	s32 a_sockfd = read_1st_arg();
	s32 a_how    = read_2nd_arg();

	if (a_sockfd < 0) {
		unix_set_errno(AIX_EBADF);
		goto out;
	}
	if (a_how < 0 || a_how > 2) {
		unix_set_errno(AIX_EINVAL);
	}

	ret = shutdown(a_sockfd, a_how);
	if (ret < 0)
		unix_set_conv_errno(errno);
out:
	TRACE("shutdown", "%d, %d", a_sockfd, a_how);
	return ret;
}
