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
int aix_getsockopt(uc_engine *uc)
{
	socklen_t l_size;
	char *ret_value;
	u32  *ret_size;  /* socklen_t on AIX and Linux are the same size. */
	s32 l_val;
	s32 l_name;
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

	/* I'm handling only SOL_SOCKET atm. */
	if (a_lvl != AIX_SOL_SOCKET) {
		unix_set_errno(AIX_EINVAL);
		goto out;
	}

	/* We handle only int-sized options for now. */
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

	/* Validate/convert both pointers. */
	if (!a_value || !(ret_value = mm_vm2host(a_value)) ||
		!a_size  || !(ret_size  = mm_vm2host(a_size))) {
		unix_set_errno(AIX_EFAULT);
		goto out;
	}

	/* Validate if retsize have enough room to fit an int. */
	if (load_be_u32(ret_size) < sizeof(int)) {
		unix_set_errno(AIX_EINVAL);
		goto out;
	}

	l_size = sizeof(int);
	if ((ret = getsockopt(sockfd, SOL_SOCKET, l_name, &l_val, &l_size)) < 0) {
		unix_set_conv_errno(errno);
		goto out;
	}

	/* Handle each output individually, if needed. */
	switch (a_name) {
		case AIX_SO_TYPE:
			l_val = linux2aix_sock_type(l_val);
			break;
		default:
			break;
	}

	if (ret < 0) {
		unix_set_conv_errno(errno);
		goto out;
	}

	store_be_s32(ret_value, l_val);
	store_be_u32(ret_size, l_size);
out:
	TRACE("getsockopt", "%d, %u, %u, 0x%x, 0x%x", sockfd, a_lvl, a_name,
		a_value, a_size);
	return ret;
}
