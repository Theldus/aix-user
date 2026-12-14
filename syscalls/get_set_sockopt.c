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

struct sockopt_args {
	s32 fd;
	s32 a_lvl, a_name;
	u32 a_value;
	u32 a_len;   /* lenght for set, guest pointer for get. */
	int l_lvl, l_name;
};

/**
 * @brief Read and convert the common arguments/values for {get/set}sockopt.
 * @param uc Unicorn context.
 * @param sa Sockopt common arguments.
 * @return Returns 0 if success, -1 otherwise (errno set).
 */
static int read_args(uc_engine *uc, struct sockopt_args *sa)
{
	sa->fd      = read_1st_arg();
	sa->a_lvl   = read_2nd_arg();
	sa->a_name  = read_3rd_arg();
	sa->a_value = read_4th_arg();
	sa->a_len   = read_5th_arg();
	sa->l_lvl   = SOL_SOCKET;

	if (sa->fd < 0) {
		unix_set_errno(AIX_EINVAL);
		return -1;
	}

	if (sa->a_lvl == AIX_SOL_SOCKET) {
		switch (sa->a_name) {
			case AIX_SO_REUSEADDR:
			case AIX_SO_KEEPALIVE:
			case AIX_SO_REUSEPORT:
			case AIX_SO_SNDBUF:
			case AIX_SO_RCVBUF:
			case AIX_SO_TYPE:
				sa->l_name = aix2linux_sockopt(sa->a_name);
				break;
			default: /* SNDTIMEO/RCVTIMEO, and etc. */
				unix_set_errno(AIX_ENOPROTOOPT);
				return -1;
		}
	}

	/* Convert AIX_IPPROTO_TCP/SOL_TCP options. */
	else if (sa->a_lvl == AIX_IPPROTO_TCP) {
		sa->l_lvl = SOL_TCP;
		switch (sa->a_name) {
			case AIX_TCP_NODELAY:
				sa->l_name = TCP_NODELAY;
				break;
			default:
				unix_set_errno(AIX_ENOPROTOOPT);
				return -1;
		}
	}

	else {
		unix_set_errno(AIX_EINVAL);
		return -1;
	}
	return 0;
}

/**
 * @brief Set socket options syscall
 *
 * Handles the AIX setsockopt syscall, which sets the socket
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
int aix_setsockopt(uc_engine *uc)
{
	struct sockopt_args sa;
	char *value;
	s32 l_val;
	int ret;

	ret = -1;

	if (read_args(uc, &sa) < 0)
		goto out;

	if (!sa.a_value || !(value = mm_vm2host(sa.a_value))) {
		unix_set_errno(AIX_EFAULT);
		goto out;
	}

	/* Negative or small. */
	if (sa.a_len > INT32_MAX || sa.a_len < sizeof(s32)) {
		unix_set_errno(AIX_EINVAL);
		goto out;
	}

	l_val = load_be_s32(value);
	ret   = setsockopt(sa.fd, sa.l_lvl, sa.l_name, &l_val, sizeof(l_val));
	if (ret < 0)
		unix_set_conv_errno(errno);

out:
	TRACE("setsockopt", "%d, %d, %d, 0x%x, %u",
		sa.fd, sa.a_lvl, sa.a_name, sa.a_value, sa.a_len);
	return ret;
}

/**
 * @brief Get socket options syscall
 *
 * Handles the AIX getsockopt syscall, which getthe socket
 * options by the provided fd, level and option name.
 *
 * AIX calling convention:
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
int aix_getsockopt(uc_engine *uc)
{
	struct sockopt_args sa;
	char *value, *len_ptr;
	socklen_t l_len;
	u32 g_len;
	s32 l_val;
	int ret;

	ret = -1;

	if (read_args(uc, &sa) < 0)
		goto out;

	/* Len must always point to something valid. */
	if (!sa.a_len || !(len_ptr = mm_vm2host(sa.a_len))) {
		unix_set_errno(AIX_EFAULT);
		goto out;
	}

	/* Negative or small. */
	g_len = load_be_u32(len_ptr);
	if (g_len > INT32_MAX || g_len < sizeof(s32)) {
		unix_set_errno(AIX_EINVAL);
		goto out;
	}

	/* Linux do not requires value to exist, but AIX seems to do so */
	if (!sa.a_value || !(value = mm_vm2host(sa.a_value))) {
		unix_set_errno(AIX_EFAULT);
		goto out;
	}

	l_len = sizeof(l_val);
	ret = getsockopt(sa.fd, sa.l_lvl, sa.l_name, &l_val, &l_len);
	if (ret < 0) {
		unix_set_conv_errno(errno);
		goto out;
	}

	if (sa.l_lvl == SOL_SOCKET && sa.l_name == SO_TYPE)
		l_val = linux2aix_sock_type(l_val);

	store_be_s32(value,   l_val);
	store_be_u32(len_ptr, l_len);

out:
	TRACE("getsockopt", "%d, %u, %u, 0x%x, 0x%x",
		sa.fd, sa.a_lvl, sa.a_name, sa.a_value, sa.a_len);
	return ret;
}
