#ifndef __KSU_H_SUCOMPAT
#define __KSU_H_SUCOMPAT
#include <asm/ptrace.h>
#include <linux/types.h>
#include "compat/kernel_compat.h"

#ifdef KSU_COMPAT_USE_STATIC_KEY
extern struct static_key_true ksu_su_compat_enabled;
#else
extern bool ksu_su_compat_enabled;
#endif

void ksu_sucompat_init(void);
void ksu_sucompat_exit(void);

// Handler functions exported for hook_manager
int ksu_handle_faccessat(int *dfd, const char __user **filename_user, int *mode, int *__unused_flags);
int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags);

int ksu_handle_post_execve_common(int *fd, const char **filename, void *argv, void *envp, int *flags, int *retval);


// we have a huge number spare TIFs can use
// https://elixir.bootlin.com/linux/v7.2.2/source/arch/arm64/include/asm/thread_info.h#L90
// https://elixir.bootlin.com/linux/v7.2.2/source/arch/arm/include/asm/thread_info.h#L154
// https://elixir.bootlin.com/linux/v7.2.2/source/arch/x86/include/asm/thread_info.h#L103
// 23 - 31 is spare in arm32  (9 tifs)
// 32 - 63 is spare in arm64  (32 tifs)
// 28 - 31 is spare in x86    (4 tifs)
// 28 - 63 is spare in x86-64 (36 tifs)

// 63 already used as TIF_KSU_DISABLE_ESCAPE_WITH_ROOT (64bit)
// 31 already used as TIF_KSU_DISABLE_ESCAPE_WITH_ROOT (32bit)
// TIF_PROC_IN_KSU_EXECVE may reuse in future? because it only useful when current->in_execve=1
#ifdef CONFIG_64BIT
#define TIF_PROC_NON_PRIVILEGE 62
#define TIF_PROC_IN_KSU_EXECVE 61
#else
#define TIF_PROC_NON_PRIVILEGE 30
#define TIF_PROC_IN_KSU_EXECVE 29
#endif

static inline bool ksu_is_current_proc_unprivillege(void)
{
    return (likely(test_thread_flag(TIF_PROC_NON_PRIVILEGE)));
}

static inline void ksu_set_current_proc_unprivillege(void)
{
    set_thread_flag(TIF_PROC_NON_PRIVILEGE);
}

static inline void ksu_clear_current_proc_unprivillege(void)
{
    clear_thread_flag(TIF_PROC_NON_PRIVILEGE);
}

#endif
