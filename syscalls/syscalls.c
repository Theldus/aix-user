/**
 * aix-user: a public-domain PoC/attempt to run 32-bit AIX binaries
 * on Linux via Unicorn, same idea as 'qemu-user', but for AIX+PPC
 * Made by Theldus, 2025-2026
 */

/*
 * AIX syscalls
 */

#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include "syscalls.h"
#include "log.h"
#include "mm.h"
#include "util.h"
#include "third_party/khash.h"

/**
 * AIX syscall entry point address.
 * This is the well-known address where all syscalls are dispatched from.
 */
#define SYSCALL_ADDR 0x3700

/**
 * Maximum number of syscalls that can be registered.
 * Each /unix symbol import creates an entry in the syscall table.
 */
#define MAX_SYSCALLS 1024

/**
 * Syscall handler stub code.
 * This is a simple PowerPC code sequence that returns immediately:
 *   blr (Branch to Link Register) - returns to caller
 *   nop (No Operation)            - alignment padding
 *
 * The actual syscall handling is done by our Unicorn hook,
 * not by executing this code.
 */
#define SYSCALL_HDLR \
	"\x4e\x80\x00\x20" /* blr */ \
	"\x60\x00\x00\x00" /* nop */

/**
 * Debug logging macro for syscall subsystem.
 * Currently always enabled; will be disabled in release builds.
 */
#define SYS(...) \
	do { \
		if (args.trace_loader) \
		  log_printf("[syscalls] " __VA_ARGS__); \
	} while (0)

/* Next available address for /unix function descriptors. */
static u32 next_desc_addr;

/**
 * Syscall implementation function pointer type.
 * All syscall handlers must match this signature.
 *
 * @return Return value to be placed in r3 (or -1 on error).
 */
typedef int (*syscall_fn)(uc_engine *uc);

/**
 * Unix syscall descriptor entry.
 * Each imported /unix symbol gets an entry here, mapping symbol names
 * to function descriptors and syscall implementations.
 */
struct unix_syscall_entry {
	/* Index in sys_table[] (NULL if unimplemented).*/
	const struct sys_table_entry *entry;
	const char *sym_name;  /* Symbol name (e.g., "kwrite", "_exit").  */
	u32 desc_addr;         /* VM address of function descriptor.      */
};

/* Unicorn engine instance (initialized in syscalls_init). */
static uc_engine *g_uc = NULL;

/* Number of registered syscalls. */
static int next_syscall_idx;

/* Unicorn hook handle for syscall interception. */
static uc_hook syscall_trace;

/* Array of all registered /unix syscalls. */
static struct unix_syscall_entry unix_syscalls[MAX_SYSCALLS];

/**
 * Table mapping syscall names to their implementations.
 * When a /unix symbol is imported, we search this table to find
 * the corresponding implementation.
 */
static struct sys_table_entry sys_table[] = {
	{"kwrite",         aix_kwrite},
	{"_exit",          aix__exit},
	{"kioctl",         aix_kioctl},
	{"read_sysconfig", aix_read_sysconfig},
	{"__loadx",        aix___loadx},
	{"kfcntl",         aix_kfcntl},
	{"vmgetinfo",      aix_vmgetinfo},
	{"brk",            aix_brk},
	{"sbrk",           aix_sbrk},
	{"__libc_sbrk",    aix___libc_sbrk},
	{"getuidx",        aix_getuidx},
	{"getgidx",        aix_getgidx},
	{"statx",          aix_statx},
	{"kopen",          aix_kopen},
	{"close",          aix_close},
	{"kread",          aix_kread},
	{"fstatx",         aix_fstatx},
	{"klseek",         aix_klseek},
	{"lseek",          aix_lseek},
	{"getdirent64",    aix_getdirent64},
	{"mntctl",         aix_mntctl},
	{"sys_parm",       aix_sys_parm},
	{"_getpid",        aix__getpid},
	{"_getppid",       aix__getppid},
	{"_getpgrp",       aix__getpgrp},
	{"access",         aix_access},
	{"unlink",         aix_unlink},
	{"rmdir",          aix_rmdir},
	{"accessx",        aix_accessx},
	{"times",          aix_times},
	{"appgetrlimit",   aix_appgetrlimit},
	{"getrlimit64",    aix_getrlimit64},
	{"chmod",          aix_chmod},
	{"umask",          aix_umask},
	{"chown",          aix_chown},
	{"chdir",          aix_chdir},
	{"fchdir",         aix_fchdir},
	{"uname",          aix_uname},
	{"unamex",         aix_unamex},
	{"kill",           aix_kill},
	{"_nsleep",        aix__nsleep},
	{"_clock_nanosleep", aix__clock_nanosleep},
	{"truncate",       aix_truncate},
	{"ktruncate",      aix_ktruncate},
	{"ftruncate",      aix_ftruncate},
	{"kftruncate",     aix_kftruncate},
	{"mmap",           aix_mmap},
	{"kmmap",          aix_kmmap},
	{"munmap",         aix_munmap},
	{"kpread",         aix_kpread},
	{"kpwrite",        aix_kpwrite},
	{"fchmod",         aix_fchmod},
	{"fchown",         aix_fchown},
	{"shmat",          aix_shmat},
	{"shmdt",          aix_shmdt},
	{"pipe",           aix_pipe},
	{"kfork",          aix_kfork},
	{"kwaitpid",       aix_kwaitpid},
	{"kwaitpid64",     aix_kwaitpid64},
	{"rename",         aix_rename},
	{"renameat",       aix_renameat},
	{"statfs",         aix_statfs},
	{"statfs64",       aix_statfs64},
	{"fstatfs",        aix_fstatfs},
	{"fstatfs64",      aix_fstatfs64},
	{"mkdir",          aix_mkdir},
	{"mkdirat",        aix_mkdirat},
	{"shmget",         aix_shmget},
	{"shmctl",         aix_shmctl},
	{"utimes",         aix_utimes},
	{"__chxacl",       aix___chxacl},
	{"chpriv",         aix_chpriv},
	{"fchpriv",        aix_fchpriv},
	{"execve",         aix_execve},
	{"readlink",       aix_readlink},
	{"appsetrlimit",   aix_appsetrlimit},
	{"setrlimit64",    aix_setrlimit64},
	{"symlink",        aix_symlink},
	{"lchown",         aix_lchown},
	{"link",           aix_link},
	{"socket",         aix_socket},
	{"getsockopt",     aix_getsockopt},
	{"connext",        aix_connext},
	{"_esend",         aix__esend},
	{"_erecv",         aix__erecv},
	{"shutdown",       aix_shutdown},
	{"setsockopt",     aix_setsockopt},
	{"bind",           aix_bind},
	{"listen",         aix_listen},
	{"accept1",        aix_accept1},
	{"auditproc",      aix_auditproc},
	{"seteuid",        aix_seteuid},
	{"setuid",         aix_setuid},
	{"_thread_self",   aix__thread_self},
	{"getdomainname",  aix_getdomainname},
	{"ngetsockname",   aix_ngetsockname},
	{"_select",        aix__select},
	{"_poll",          aix__poll},
	{"_enrecvfrom",    aix__enrecvfrom},
};

KHASH_MAP_INIT_STR(systable, const struct sys_table_entry *);
khash_t(systable) *kh_systable;

/**
 * @brief For a given symbol name pointed by @p sym_name
 * returns a 'struct sys_table_entry' if there is an
 * implementation for that syscall, NULL otherwise.
 *
 * @param sym_name Symbol to lookup.
 * @return Returns the syscall entry if found, NULL if
 * there is none available.
 */
const struct sys_table_entry *syscall_get_hndlr(const char *sym_name) {
	const struct sys_table_entry *entry;
	khint_t it;

	it = kh_get(systable, kh_systable, sym_name);
	if (it == kh_end(kh_systable))
		return NULL;

	entry = kh_val(kh_systable, it);
	return entry;
}

/**
 * @brief Read a PowerPC General Purpose Register.
 *
 * @param gpr Register number (0-31).
 * @return Value of the register.
 */
u32 read_gpr(u32 gpr)
{
	uc_err err;
	u32 value;
	if (gpr > 31)
		errx(1, "read_gpr: invalid GPR %d (must be 0-31)\n", gpr);
	err = uc_reg_read(g_uc, UC_PPC_REG_0 + gpr, &value);
	if (err)
		errx(1, "Failed to read GPR %d: %s\n", gpr, uc_strerror(err));
	return value;
}

/**
 * @brief Write a PowerPC General Purpose Register.
 *
 * @param gpr Register number (0-31).
 * @param val Value to write.
 */
void write_gpr(u32 gpr, u32 val)
{
	uc_err err;
	if (gpr > 31)
		errx(1, "write_gpr: invalid GPR %d (must be 0-31)\n", gpr);
	err = uc_reg_write(g_uc, UC_PPC_REG_0 + gpr, &val);
	if (err)
		errx(1, "Failed to write GPR %d: %s\n", gpr, uc_strerror(err));
}

/* Read N syscalls arguments. */
u32 read_1st_arg(void) { return read_gpr(3); }
u32 read_2nd_arg(void) { return read_gpr(4); }
u32 read_3rd_arg(void) { return read_gpr(5); }
u32 read_4th_arg(void) { return read_gpr(6); }
u32 read_5th_arg(void) { return read_gpr(7); }
u32 read_6th_arg(void) { return read_gpr(8); }
u32 read_7th_arg(void) { return read_gpr(9); }
u32 read_8th_arg(void) { return read_gpr(10); }

/**
 * @brief Write syscall return value.
 *
 * By PowerPC ABI convention, syscall return values are placed in r3.
 *
 * @param val Return value to write.
 */
void write_ret_value(u32 val) {
	write_gpr(3, val);
}

/**
 * @brief Create or reuse a /unix function descriptor for a symbol.
 *
 * This function creates synthetic function descriptors for /unix symbols
 * instead of loading the actual /unix kernel image. Each descriptor points
 * to our syscall dispatcher at 0x3700.
 *
 * Function descriptor format (3 words):
 *   [0] = Function address (always SYSCALL_ADDR = 0x3700)
 *   [1] = TOC anchor (we use this to store the syscall index)
 *   [2] = Environment pointer (same as [1])
 *
 * When libc calls through this descriptor, it will:
 *   1. Load 0x3700 into CTR
 *   2. Load the syscall index into r2
 *   3. Branch to 0x3700
 *   4. Our Unicorn hook intercepts execution at 0x3700
 *   5. We read r2 to determine which syscall was invoked
 *
 * @param sym_name Symbol name (e.g., "kwrite", "_exit").
 * @return VM address of the function descriptor.
 */
u32 syscall_register(const char *sym_name)
{
	int i;
	int idx;
	u32 *h_desc;
	const struct sys_table_entry *entry;

	/*
	 * Check if this symbol already has a descriptor to avoid duplicates.
	 */
	for (i = 0; i < next_syscall_idx; i++) {
		if (strcmp(sym_name, unix_syscalls[i].sym_name) == 0) {
			SYS("Reusing /unix descriptor '%s': desc=0x%x, index=%d\n",
			    sym_name, unix_syscalls[i].desc_addr, i);
			return unix_syscalls[i].desc_addr;
		}
	}

	/* Symbol doesn't exist yet, create a new descriptor. */
	if (next_syscall_idx >= MAX_SYSCALLS)
		errx(1, "Too many /unix syscalls! Increase MAX_SYSCALLS\n");

	idx = next_syscall_idx++;

	/*
	 * Build the function descriptor.
	 * Note: Values are stored in big-endian (AIX PowerPC is big-endian).
	 */
	if (!(h_desc = mm_vm2host(next_desc_addr)))
		errx(1, "Unable to find mapping to next_desc_addr!!\n");
	
	h_desc[0] = tobe32(SYSCALL_ADDR);  /* Entry point: 0x3700            */
	h_desc[1] = tobe32(idx);           /* TOC/syscall index              */
	h_desc[2] = h_desc[1];             /* Environment (same as TOC)      */

	/* Register the new syscall. */
	unix_syscalls[idx].sym_name  = sym_name;
	unix_syscalls[idx].desc_addr = next_desc_addr;
	unix_syscalls[idx].entry     = NULL;
	next_desc_addr += 12; /* Each descriptor is 12 bytes (3 words) */

	SYS("Created /unix descriptor for '%s': desc=0x%x, index=%d\n",
	    sym_name, unix_syscalls[idx].desc_addr, idx);

	/* Check if we have an implementation for this syscall. */
	entry = syscall_get_hndlr(sym_name);
	if (entry) {
		unix_syscalls[idx].entry = entry;
		SYS("Symbol/syscall '%s' found in sys_table!\n", sym_name);
	}

	return unix_syscalls[idx].desc_addr;
}

/**
 * @brief Generic syscall handler/dispatcher.
 *
 * This function is called by Unicorn whenever execution reaches 0x3700
 * (SYSCALL_ADDR). It reads the syscall number from r2, looks up the
 * corresponding handler, and dispatches to it.
 *
 * The syscall number in r2 is actually an index into our unix_syscalls[]
 * array, which was set up when we created the function descriptor.
 *
 * @param uc        Unicorn engine instance.
 * @param addr      Address where the hook was triggered (always 0x3700).
 * @param size      Instruction size (unused).
 * @param user_data Optional user data (unused).
 */
static void syscall_handler(uc_engine *uc, uint64_t addr, uint32_t size,
	void *user_data)
{
	struct unix_syscall_entry *sys;
	u32 sys_nr;
	int ret;

	(void)uc;
	(void)size;
	(void)user_data;

	sys_nr = read_gpr(2);

	/* Validate syscall number. */
	if (sys_nr >= (u32)next_syscall_idx) {
		warn(">>>> INVALID SYSCALL NUMBER: %d <<<<\n", sys_nr);
		write_ret_value((u32)-1);
		return;
	}

	sys = &unix_syscalls[sys_nr];
	SYS("Syscall at 0x%" PRIx64 ", nr=%d, name='%s'\n",
	    addr, sys_nr, sys->sym_name);

	/* Check if we have an implementation for this syscall. */
	if (!sys->entry) {
		warn(">>> UNIMPLEMENTED SYSCALL: '%s' <<<\n", sys->sym_name);
		write_ret_value((u32)-1);
		return;
	}

	/* Dispatch to the handler and write return value. */
	ret = sys->entry->handler(uc);
	write_ret_value(ret);
}

/**
 * @brief Initialize the syscall subsystem.
 *
 * This function must be called once during VM initialization, before
 * any libraries are loaded. It:
 *   1. Sets up the global Unicorn engine reference
 *   2. Allocates memory for /unix function descriptors
 *   3. Maps the syscall entry point at 0x3700
 *   4. Installs a Unicorn hook to intercept syscalls
 *
 * @param uc Unicorn engine instance.
 */
void syscalls_init(uc_engine *uc)
{
	khint_t it;
	uc_err err;
	char *h_sys;
	size_t i;
	int ret;

	if (!uc)
		errx(1, "syscalls_init: NULL uc_engine pointer\n");

	if (!(h_sys = mm_vm2host(SYSCALL_ADDR)))
		errx(1, "Syscalls are not mapped?\n");

	/* Initialize global state. */
	g_uc = uc;
	next_syscall_idx = 0;
	next_desc_addr   = UNIX_DESC_ADDR;

	/* Write the syscall stub code at 0x3700. */
	memcpy(h_sys, SYSCALL_HDLR, sizeof(SYSCALL_HDLR) - 1);

	/* Install Unicorn hook to intercept syscalls. */
	err = uc_hook_add(g_uc, &syscall_trace, UC_HOOK_CODE,
	                  syscall_handler, NULL, SYSCALL_ADDR, SYSCALL_ADDR);
	if (err)
		errx(1, "Failed to install syscall hook: %s\n",
		     uc_strerror(err));

	/* Initialize syscall hashtable. */
	kh_systable = kh_init(systable);
	if (!kh_systable)
		errx(1, "Unable to initialize syscall hash table!\n");

	for (i = 0; i < sizeof(sys_table) / sizeof(sys_table[0]); i++) {
		it = kh_put(systable, kh_systable, sys_table[i].name, &ret);
		if (ret < 0)
			errx(1, "Failed to add element into the syscall htable!\n");
		kh_val(kh_systable, it) = &sys_table[i];
	}
}
