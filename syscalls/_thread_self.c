/**
 * aix-user: a public-domain PoC/attempt to run 32-bit AIX binaries
 * on Linux via Unicorn, same idea as 'qemu-user', but for AIX+PPC
 * Made by Theldus, 2025-2026
 */

#include <unistd.h>
#include "syscalls.h"
#include "unix.h"
#include "aix_errno.h"

/* aix-user *do not* support threads
 * This is just to make AIX's libc/programs happy
 * Since we are single-thread, I'm returning the PID instead.
 */

/**
 * @brief _thread_self(2) syscall handler.
 *
 * Gets the thread ID of the current thread.
 * This is not POSIX aligned.
 *
 * AIX calling convention:
 *   <no params>
 *
 * Return value (in r3):
 *   Returns the TID of the current thread (lways succeeds).
 */
int aix__thread_self(uc_engine *uc)
{
	int ret = getpid();
	TRACE("_thread_self", " ");
	return ret;
}
