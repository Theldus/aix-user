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
 * @brief socket syscall handler.
 *
 * Handles the AIX socket syscall, which creats a file descriptor
 * for communication and returns its fd.
 *
 * AIX calling convention:
 *   r3 = address family/domain (AF_INET/AF_INET6...)
 *   r4 = type (SOCK_STREAM, DGRAM...)
 *   r5 = protocol (usually 0)
 *
 * Return value (in r3):
 *   Returns 0 if success, -1 otherwise (errno set).
 */
int aix_socket(uc_engine *uc)
{
	int ret = -1;
	u32 a_family = read_1st_arg();
	u32 a_type   = read_2nd_arg();
	u32 a_proto  = read_3rd_arg();
	int l_family, l_type, l_proto;

	if ((l_family = aix2linux_addr_family(a_family)) < 0) {
		unix_set_errno(AIX_EAFNOSUPPORT);
		goto out;
	}
	if ((l_type = aix2linux_sock_type(a_type)) < 0) {
		unix_set_errno(AIX_EINVAL);
		goto out;
	}
	if ((l_proto = aix2linux_proto(a_proto)) < 0) {
		unix_set_errno(AIX_EPROTONOSUPPORT);
		goto out;
	}

	ret = socket(l_family, l_type, l_proto);
	if (ret < 0)
		unix_set_conv_errno(errno);
out:
	TRACE("socket", "%d, %d, %d", a_family, a_type, a_proto);
	return ret;
}
