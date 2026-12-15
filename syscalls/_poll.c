/**
 * aix-user: a public-domain PoC/attempt to run 32-bit AIX binaries
 * on Linux via Unicorn, same idea as 'qemu-user', but for AIX+PPC
 * Made by Theldus, 2025-2026
 */

#include <poll.h>

#include "aix_errno.h"
#include "aix_socket.h"
#include "aix_time.h"
#include "syscalls.h"
#include "unix.h"
#include "mm.h"

/**
 * @brief Converts the provided AIX pollfd pointed to by @p apfd
 * into the equivalent Linux pollfd structure.
 *
 * @param apfd AIX pollfd structure.
 * @param nfds Amount of file descriptors.
 *
 * @return If success, returns a newly allocated Linux pollfd
 * structure. Otherwise, returns NULL.
 */
static struct pollfd *
aix2linux_poll(const struct aix_pollfd *apfd, int nfds)
{
	int i;
	u16 aevnt, levnt;
	struct pollfd *lpfd;

	if (!(lpfd = calloc(nfds, sizeof(*lpfd)))) {
		unix_set_errno(AIX_ENOMEM);
		return NULL;
	}
	for (i = 0; i < nfds; i++) {
		aevnt          = frombe16(apfd[i].events);
		levnt          = aix2linux_pollevnt(aevnt);
		lpfd[i].fd     = frombe32(apfd[i].fd);
		lpfd[i].events = levnt;
	}
	return lpfd;
}

/**
 * @brief Converts the provided Linux pollfd structure pointed to by
 * @p lpfd into the provided AIX @p apfd structure.
 *
 * This assumes the @p apfd was already filled by a previous call.
 *
 * @param apfd (Output) Pointer to the AIX pollfd struct.
 * @param lpfd (Input)  Pointer to the Linux pollfd struct.
 * @param nfds          Amount of file descriptors.
 */
static void
linux2aix_poll(struct aix_pollfd *apfd, const struct pollfd *lpfd, int nfds)
{
	int i;
	u16 aevnt, levnt;
	for (i = 0; i < nfds; i++) {
		levnt = lpfd[i].revents;
		aevnt = linux2aix_pollevnt(levnt);
		aevnt = tobe16(aevnt);
		apfd[i].revents = aevnt;
	}
}

/**
 * @brief AIX's _poll(2) syscall
 *
 * Equivalent to POSIX's poll(2) system call.
 *
 * AIX calling convention:
 *   r3 = struct pollfd *fds
 *   r4 = int nfds
 *   r5 = int timeout (milliseconds)
 *
 * Return value (in r3):
 *   If error, returns -1 (errno set), otherwise, returns the number of
 *   file descriptors that were set to a non-zero value in revents. If
 *   none (timeout), it might return 0.
 *
 * Note: The structure pollfd on AIX and Linux have the same types and
 * size =).
 */
int aix__poll(uc_engine *uc)
{
	struct aix_pollfd *apfd = NULL;
	struct pollfd *lpfd     = NULL;
	int ret     = -1;
	u32 afds    = read_1st_arg();
	s32 nfds    = read_2nd_arg();
	s32 timeout = read_3rd_arg();

	if (!afds || !(apfd = mm_vm2host(afds))) {
		unix_set_errno(AIX_EFAULT);
		goto out;
	}
	if (nfds <= 0) {
		unix_set_errno(AIX_EINVAL);
		goto out;
	}

	/* Convert AIX poll structure into Linux pollfd. */
	if (!(lpfd = aix2linux_poll(apfd, nfds)))
		goto out;

	if ((ret = poll(lpfd, nfds, timeout)) < 0) {
		unix_set_conv_errno(errno);
		goto out;
	}

	/* Convert the Linux revents to AIX pollfd. */
	linux2aix_poll(apfd, lpfd, nfds);
out:
	free(lpfd);
	TRACE("_poll", "0x%x, %d, %d", afds, nfds, timeout);
	return ret;
}
