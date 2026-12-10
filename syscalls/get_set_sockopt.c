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

#include <netinet/tcp.h>

/**
 * @brief Get/Set socket options syscall
 *
 * Handles the AIX {get/set{sockopt syscall, which {get/set} the socket
 * options by the provided fd, level and option name.
 *
 * AIX cailling convention:
 *   r3 = sock fd
 *   r4 = level                                (a_lvl)
 *   r5 = option name id                       (a_name)
 *   r6 = option value pointer                 (a_value)
 *   r7 = returned/provided option value size  (a_size)
 *
 * Return value (in r3):
 *   Returns 0 if success, -1 otherwise (errno set).
 *
 * Notes:
 * - socklen_t on AIX and Linux are the same size.
 */
int do_get_set_sockopt(uc_engine *uc, int is_get)
{
	socklen_t l_size;
	char *value;
	u32  *size;
	s32 l_val;
	s32 l_name;
	s32 l_lvl   = SOL_SOCKET;
	s32 sockfd  = read_1st_arg();
	u32 a_lvl   = read_2nd_arg();
	u32 a_name  = read_3rd_arg();
	u32 a_value = read_4th_arg();
	u32 a_size  = read_5th_arg();
	int ret = -1;

	if (sockfd < 0) {
		unix_set_errno(AIX_EBADF);
		goto out;
	}

	/* I'm handling SOL_SOCKET and SOL_TCP atm. */
	if (a_lvl != AIX_SOL_SOCKET && a_lvl != AIX_IPPROTO_TCP) {
		unix_set_errno(AIX_EINVAL);
		goto out;
	}

	/* We handle only int-sized options for now. */
	if (a_lvl == AIX_SOL_SOCKET) {
		switch (a_name) {
			case AIX_SO_REUSEADDR:
			case AIX_SO_KEEPALIVE:
			case AIX_SO_REUSEPORT:
			case AIX_SO_SNDBUF:
			case AIX_SO_RCVBUF:
			case AIX_SO_TYPE:
				l_name = aix2linux_sockopt(a_name);
				break;
			default: /* SNDTIMEO/RCVTIMEO, and etc. */
				unix_set_errno(AIX_ENOPROTOOPT);
				goto out;
		}
	}

	/* Convert AIX_IPPROTO_TCP/SOL_TCP options. */
	else {
		l_lvl = SOL_TCP;
		switch (a_name) {
			case AIX_TCP_NODELAY:
				l_name = TCP_NODELAY;
				break;
			default:
				unix_set_errno(AIX_ENOPROTOOPT);
				goto out;
		}
	}

	/* Validate/convert both pointers. */
	if (!a_value || !(value = mm_vm2host(a_value))) {
		unix_set_errno(AIX_EFAULT);
		goto out;
	}
	if (!a_size || (is_get && !(size = mm_vm2host(a_size)) )) {
		unix_set_errno(AIX_EINVAL);
		goto out;
	}

	/* Validate if size matches the expected int size */
	if (is_get) {
		if (load_be_u32(size) < sizeof(int)) {
			unix_set_errno(AIX_EINVAL);
			goto out;
		}
	} else {
		if (a_size < sizeof(int)) {
			unix_set_errno(AIX_EINVAL);
			goto out;
		}
	}

	l_size = sizeof(int);
	if (is_get) ret = getsockopt(sockfd, l_lvl, l_name, &l_val, &l_size);
	else        ret = setsockopt(sockfd, l_lvl, l_name, &l_val,  l_size);

	if (ret < 0) {
		unix_set_conv_errno(errno);
		goto out;
	}

	/* For GET: handle each output individually, if needed. */
	if (is_get) {
		switch (a_name) {
			case AIX_SO_TYPE:
				l_val = linux2aix_sock_type(l_val);
				break;
			default:
				break;
		}
		store_be_s32(value, l_val);
		store_be_u32(size, l_size);
	}

out:
	TRACE(is_get ? "getsockopt" : "setsockopt",
	      is_get ? "%d, %u, %u, 0x%x, 0x%x" :
	               "%d, %u, %u, 0x%x, %u",
		sockfd, a_lvl, a_name, a_value, a_size);
	return ret;
}

/**
 * @brief Get socket options syscall
 *
 * Handles the AIX getsockopt syscall, which get the socket options
 * by the provided fd, level and option name.
 *
 * AIX cailling convention:
 *   r3 = sock fd
 *   r4 = level                       (a_lvl)
 *   r5 = option name id              (a_name)
 *   r6 = option value pointer        (a_value)
 *   r7 = returned option value size  (a_size)
 *
 * Return value (in r3):
 *   Returns 0 if success, -1 otherwise (errno set).
 */
int aix_getsockopt(uc_engine *uc) {
	return do_get_set_sockopt(uc, 1);
}

/**
 * @brief Set socket options syscall.
 * Same behavior as getsockopt(2), just calls a different
 * funciont.
 */
int aix_setsockopt(uc_engine *uc) {
	return do_get_set_sockopt(uc, 0);
}
