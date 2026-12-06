/**
 * aix-user: a public-domain PoC/attempt to run 32-bit AIX binaries
 * on Linux via Unicorn, same idea as 'qemu-user', but for AIX+PPC
 * Made by Theldus, 2025-2026
 */

#include <unistd.h>
#include "aix_socket.h"
#include "syscalls.h"
#include "unix.h"
#include "aix_errno.h"
#include "mm.h"

/**
 * @brief AIX's getdomainname(2) syscall
 *
 * Seems to be aligned with the Linux's (libc, not syscall!) function
 * of the same name. Please note that this is not POSIX!.
 *
 * AIX calling convention:
 *   r3 = name buffer (char *)
 *   r4 = buffer length
 *
 * Return value (in r3):
 *   Returns 0 if success, -1 otherwise (errno set).
 */
int aix_getdomainname(uc_engine *uc)
{
	int ret    = -1;
	char *abuff = NULL;
	s32  buffer = read_1st_arg();
	u32  buflen = read_2nd_arg();

	if (!buffer || !buflen || !(abuff = mm_vm2host(buffer))) {
		unix_set_errno(AIX_EFAULT);
		goto out;
	}

	ret = getdomainname(abuff, buflen);
	if (ret < 0)
		unix_set_conv_errno(errno);

	/*
	 * When there's no domain, Linux return '(none)', while
	 * AIX returns an empty string.
	 */
	if (!strcmp(abuff, "(none)"))
		memset(abuff, 0, sizeof "(none)");
out:
	TRACE("getdomainname", "%x, %u", buffer, buflen);
	return ret;
}
