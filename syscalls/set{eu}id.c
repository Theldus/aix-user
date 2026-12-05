/**
 * aix-user: a public-domain PoC/attempt to run 32-bit AIX binaries
 * on Linux via Unicorn, same idea as 'qemu-user', but for AIX+PPC
 * Made by Theldus, 2025-2026
 */

#define _GNU_SOURCE
#include <unistd.h>
#include "syscalls.h"
#include "unix.h"
#include "aix_errno.h"

/**
 * @brief seteuid syscall handler.
 *
 * Sets the effective user ID of the current process.
 *
 * AIX calling convention:
 *   r3 = euid
 *
 * Return value (in r3):
 *   if success, returns 0, otherwise, -1 if errno set.
 */
int aix_seteuid(uc_engine *uc)
{
	int ret;
	u32 euid = read_1st_arg();

	ret = seteuid(euid);
	if (ret < 0)
		unix_set_conv_errno(errno);

	TRACE("seteuid", "%d", euid);
	return ret;
}

/**
 * @brief setuid syscall handler.
 *
 * Sets the user ID of the current process.
 *
 * AIX calling convention:
 *   r3 = uid
 *
 * Return value (in r3):
 *   if success, returns 0, otherwise, -1 if errno set.
 */
int aix_setuid(uc_engine *uc)
{
	int ret;
	u32 uid = read_1st_arg();

	ret = setuid(uid);
	if (ret < 0)
		unix_set_conv_errno(errno);

	TRACE("setuid", "%d", uid);
	return ret;
}
