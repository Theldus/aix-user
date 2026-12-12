/**
 * aix-user: a public-domain PoC/attempt to run 32-bit AIX binaries
 * on Linux via Unicorn, same idea as 'qemu-user', but for AIX+PPC
 * Made by Theldus, 2025-2026
 */

#include <sys/select.h>

#include "aix_errno.h"
#include "aix_socket.h"
#include "aix_time.h"
#include "syscalls.h"
#include "unix.h"
#include "mm.h"

/**
 * @brief For a given Linux fd_set @p lfds and an AIX @p afds, converts
 * the AIX structure into the Linux structure.
 * @param ldfs (Output) Linux fd_set structure.
 * @param afds (Input)  AIX fd_set structure.
 * @param nfds Number of file descriptors to set.
 */
static void
aix2linux_fdset(fd_set *lfds, const struct aix_fdset *afds, int nfds) {
	int i;
	FD_ZERO(lfds);
	for (i = 0; i < nfds; i++) {
		if (aix_fd_isset(i, afds))
			FD_SET(i, lfds);
	}
}

/**
 * @brief For a given AIX fd_set @p afds and an Linux @p lfds, converts
 * the Linux structure into the AIX structure.
 * @param afds (Output) AIX fd_set structure.
 * @param lfds (Input) Liux fd_set structure.
 * @param nfds Number of file descriptors to set/clear.
 *
 * @note We cannot 'FD_ZERO' the @p afds structure, since we should
 * *not* touch anything above the range specified. Thus, we need
 * to manually set/clear all bits accordingly with the Linux
 * results.
 */
static void
linux2aix_fdset(struct aix_fdset *afds, const fd_set *lfds, int nfds) {
	int i;
	for (i = 0; i < nfds; i++) {
		if (FD_ISSET(i, lfds))
			aix_fd_set(i, afds);
		else
			aix_fd_clr(i, afds);
	}
}

/**
 * @brief AIX's _select(2) syscall
 *
 * Equivalent to POSIX's select(2) system call.
 *
 * AIX calling convention:
 *   r3 = nfds
 *   r4 = fd_set *readfds
 *   r5 = fd_set *writefds
 *   r6 = fd_set *exceptfds
 *   r7 = struct timeval *timeout
 *
 * Return value (in r3):
 *   If error, returns -1 (errno set), otherwise, returns the number of
 *   file descriptors that were set in all three sets. If none (timeout),
 *   it might return 0.
 *
 * Note: AIX supports up to 65536 fds, but since Linux support only up to
 * 1024, we're limiting to 1024 here!. This shouldnt be an issue for the
 * type of programs we want to run here.
 */
int aix__select(uc_engine *uc)
{
	struct aix_fdset *rfds, *wfds, *efds;
	fd_set lrfds, lwfds, lefds;
	struct aix_timeval *atv;
	struct timeval ltv;

	int ret     = -1;
	s32 nfds    = read_1st_arg();
	u32 readfds = read_2nd_arg();
	u32 writfds = read_3rd_arg();
	u32 excpfds = read_4th_arg();
	u32 timeval = read_5th_arg();
	rfds = wfds = efds =  NULL;
	atv  = NULL;

	if (nfds <= 0 || nfds > 1024) {
		unix_set_errno(AIX_EINVAL);
		goto out;
	}

	/* Oddly enough, it is not an issue to receive all params
	 * as NULLs and I confirmed: Linux & AIX behaves the same. */
	if (readfds && !(rfds = mm_vm2host(readfds))) {
		unix_set_errno(AIX_EFAULT); goto out;
	}
	if (writfds && !(wfds = mm_vm2host(writfds))) {
		unix_set_errno(AIX_EFAULT); goto out;
	}
	if (excpfds && !(efds = mm_vm2host(excpfds))) {
		unix_set_errno(AIX_EFAULT); goto out;
	}
	if (timeval && !(atv = mm_vm2host(timeval))) {
		unix_set_errno(AIX_EFAULT); goto out;
	}

	/* Convert the structures. */
	if (rfds) aix2linux_fdset(&lrfds, rfds, nfds);
	if (wfds) aix2linux_fdset(&lwfds, wfds, nfds);
	if (efds) aix2linux_fdset(&lefds, efds, nfds);

	/* Timeval too. */
	if (atv) {
		ltv.tv_sec  = (long)frombe32(atv->tv_sec);
		ltv.tv_usec = (long)frombe32(atv->tv_usec);
	}

	ret = select(nfds,
	             rfds ? &lrfds : NULL,
	             wfds ? &lwfds : NULL,
	             efds ? &lefds : NULL,
	             atv  ?  &ltv  : NULL);

	if (ret < 0)
		unix_set_conv_errno(errno);

	/* Convert back the (now updated) structures. */
	if (rfds) linux2aix_fdset(rfds, &lrfds, nfds);
	if (wfds) linux2aix_fdset(wfds, &lwfds, nfds);
	if (efds) linux2aix_fdset(efds, &lefds, nfds);

out:
	TRACE("_select", "%d, 0x%x, 0x%x, 0x%x, 0x%x",
		nfds, readfds, writfds, excpfds, timeval);
	return ret;
}
