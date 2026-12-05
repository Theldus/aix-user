/**
 * aix-user: a public-domain PoC/attempt to run 32-bit AIX binaries
 * on Linux via Unicorn, same idea as 'qemu-user', but for AIX+PPC
 * Made by Theldus, 2025-2026
 */

#include <stdlib.h>
#include <unistd.h>
#include "syscalls.h"
#include "unix.h"
#include "aix_errno.h"

/**
 * This is the auditproc syscall.
 * Apparently AIX have some kind of audit stuff, which I do not known
 * how it works nor I want to implement here, so lets just make libc
 * happy.
 */

/* Audit commands. */
#define AIX_AUDIT_QSTATUS 3 /* Return current status. */
#define AIX_AUDIT_STATUS  4 /* Set status.            */
#define AIX_AUDIT_RESUME  0
#define AIX_AUDIT_SUSPEND 1

/* Current status. */
static u32 astatus = AIX_AUDIT_RESUME;

/**
 * @brief auditproc syscall handler.
 *
 * Get or set the audit state of a process.
 * (This is obviously dummy)
 *
 * AIX calling convention:
 *   r3 = pid
 *   r4 = command
 *   r5 = argument (const char* or int)
 *   r6 = length
 *
 * Return value (in r3):
 *   If success: returns 0 or the previous audit status, if QSTATUS or
 *   STATUS was passed. Otherwise, -1 with errno set.
 */
int aix_auditproc(uc_engine *uc)
{
	u32 pid = read_1st_arg();
	u32 cmd = read_2nd_arg();
	u32 arg = read_3rd_arg();
	u32 len = read_4th_arg();
	int ret = -1;

	/* get status. */
	if (cmd == AIX_AUDIT_QSTATUS) {
		if (pid) {
			unix_set_errno(AIX_EINVAL);
			goto out;
		}
		ret = astatus;
	}
	/* set status. */
	else if (cmd == AIX_AUDIT_STATUS) {
		if (pid || (arg != AIX_AUDIT_RESUME && arg != AIX_AUDIT_SUSPEND)) {
			unix_set_errno(AIX_EINVAL);
			goto out;
		}
		ret     = astatus;
		astatus = arg;
	}

	/* anything else we do not support. */
	else {
		unix_set_errno(AIX_EINVAL);
	}

out:
	TRACE("auditproc", "%d, %d, 0x%x, %d", pid,cmd,arg,len);
	return ret;
}
