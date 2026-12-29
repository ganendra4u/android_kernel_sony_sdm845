#include <linux/version.h>
#include <linux/preempt.h>
#include <linux/mm.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
#include <linux/pgtable.h>
#else
#include <asm/pgtable.h>
#endif
#include <linux/uaccess.h>
#include <asm/current.h>
#include <linux/cred.h>
#ifdef CONFIG_COMPAT
#include <linux/compat.h>
#endif
#include <linux/fs.h>
#include <linux/types.h>
#include <linux/ptrace.h>
#include <linux/namei.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)
#include <linux/sched/task_stack.h>
#else
#include <linux/sched.h>
#endif

#include "selinux/selinux.h"

#include "arch.h"
#include "policy/allowlist.h"
#include "policy/feature.h"
#include "klog.h" // IWYU pragma: keep
#include "runtime/ksud.h"
#include "feature/sucompat.h"
#include "policy/app_profile.h"
#include "supercall/supercall.h"
#include "feature/adb_root.h"
#include "sulog/event.h"
#include "compat/kernel_compat.h"
#include "compat/syscall_no.h"
#include "ksu.h"
#include "preinit/preinit.h"

#define SU_PATH "/system/bin/su"
#define SH_PATH "/system/bin/sh"

#ifdef KSU_COMPAT_USE_STATIC_KEY
DEFINE_STATIC_KEY_TRUE(ksu_su_compat_enabled);
#else
bool ksu_su_compat_enabled __read_mostly = true;
#endif

static int su_compat_feature_get(u64 *value)
{
#ifdef KSU_COMPAT_USE_STATIC_KEY
    if (static_key_enabled(&ksu_su_compat_enabled))
        *value = 1;
    else
        *value = 0;
#else
    *value = ksu_su_compat_enabled ? 1 : 0;
#endif
    return 0;
}

static int su_compat_feature_set(u64 value)
{
    bool enable = value != 0;
#ifdef KSU_COMPAT_USE_STATIC_KEY
    if (enable)
        static_branch_enable(&ksu_su_compat_enabled);
    else
        static_branch_disable(&ksu_su_compat_enabled);
#else
    ksu_su_compat_enabled = enable;
#endif
    pr_info("su_compat: set to %d\n", enable);
    return 0;
}

static const struct ksu_feature_handler su_compat_handler = {
    .feature_id = KSU_FEATURE_SU_COMPAT,
    .name = "su_compat",
    .get_handler = su_compat_feature_get,
    .set_handler = su_compat_feature_set,
};

static const char su_path[] = SU_PATH;
static const char sh_path[] = SH_PATH;
static const char ksud_path[] = KSUD_PATH;

static char __user *ksud_user_path(void)
{
    return userspace_stack_buffer(ksud_path, sizeof(ksud_path));
}

static char __user *sh_user_path(void)
{
    return userspace_stack_buffer(sh_path, sizeof(sh_path));
}

static char __user *empty_user_path(void)
{
    return userspace_stack_buffer("", sizeof(""));
}

static bool is_ksud_exists()
{
    struct path path;

    if (kern_path(KSUD_PATH, 0, &path) < 0) {
        return false;
    }
    path_put(&path);
    return true;
}



#if defined(CONFIG_KSU_MANUAL_HOOK)

static inline int do_ksu_handle_execveat_sucompat(int *fd, const char *filename, struct user_arg_ptr *argv)
{
    const struct cred *old_cred;
    struct ksu_sulog_pending_event *pending_sucompat = NULL;
    struct path kpath;
    bool is_allowed = ksu_is_allow_uid_for_current(ksu_get_uid_t(current_uid()));

#ifdef KSU_COMPAT_USE_STATIC_KEY
    // Yep, maybe someusers love turn off sucompat <- idk how they managed to keep using it
    // But for mostly users, sucompat is enabled, so unlikely here
    if (!static_branch_unlikely(&ksu_su_compat_enabled)) {
        return -EINVAL;
    }
#else
    if (!ksu_su_compat_enabled) {
        return -EINVAL;
    }
#endif

    if (!is_allowed)
        return -EINVAL;

    if (likely(memcmp(filename, su_path, sizeof(su_path))))
        return -EINVAL;

    pr_info("do_execveat_common su found\n");

    old_cred = override_creds(ksu_cred);
    if (is_ksud_exists()) {
        pr_info("%s su->sh!\n", __func__);
    } else {
        pr_info("no ksud found, don't process execve for su!");
        revert_creds(old_cred);
        return -EINVAL;
    }

    revert_creds(old_cred);
    pending_sucompat = ksu_sulog_capture_sucompat_manual(filename, *argv, GFP_KERNEL);

    escape_with_root_profile();
    memcpy((void *)filename, ksud_path, sizeof(ksud_path));

    ksu_sulog_emit_pending(pending_sucompat, 0, GFP_KERNEL);
    set_thread_flag(TIF_PROC_IN_KSU_EXECVE);
    return 0;
}

// fd, filename, argv, envp, flags and retval were NOT provided in bprm_committed_creds (KSU_COMPAT_NO_POST_EXECVE_HOOK)!
int ksu_handle_post_execve_common(int *fd, const char **filename, void *argv, void *envp, int *flags, int *retval)
{
    if (likely(!test_thread_flag(TIF_PROC_IN_KSU_EXECVE))) {
        return -EINVAL;
    }
    ksu_install_su_fd();
    // #ifdef KSU_COMPAT_NO_POST_EXECVE_HOOK
    //     return 0;
    // #endif
    // TODO Implement tmpfd of ksud when KSU_COMPAT_NO_POST_EXECVE_HOOK is not defined
    return 0;
}

#ifdef KSU_COMPAT_USE_STATIC_KEY
extern struct static_key_true ksud_execve_key;
#else
extern bool ksud_execve_key;
#endif

static inline void ksu_handle_execveat_init(const char **filename_ptr, void *argv, void *envp)
{
    const char *filename = *filename_ptr;

    if (current->pid != 1 && is_init(current_cred())) {
        if (unlikely(strcmp(filename, KSUD_PATH) == 0)) {
            escape_to_root_for_init();
        }
        else if (likely(strstr(filename, "/app_process") == NULL && strstr(filename, "/adbd") == NULL)) {

            if (!ksu_is_current_proc_unprivillege())
                ksu_set_current_proc_unprivillege();
        }
        int ret = ksu_adb_root_handle_execve_manual(filename, (struct user_arg_ptr *)envp);
        if (ret) {
            pr_err("adb root failed: %d\n", (int)ret);
        }
    }

#ifdef CONFIG_KSU_MANUAL_HOOK
    if (current->pid == 1) {
        ksu_preinit_handle_execve_manual(filename_ptr, (struct user_arg_ptr *)argv);
    }
#endif
}

int ksu_handle_execve_common(int *fd, const char **filename_ptr, void *argv, void *envp, int *flags)
{
    struct ksu_sulog_pending_event *pending_root_execve = NULL;
    const char *filename = NULL;

    if (ksu_is_current_proc_unprivillege()) {
        return -EINVAL;
    }

    // We only care AT_FDCWD & flags = 0
    // check int* fd and int* flags, because they might NOT ptr
    // Who exactly is so fond of type casting that even wrote it into the old version of documentation?
    if (fd == (int *)AT_FDCWD && flags == 0) {
        goto skip_check;
    }

    if (*fd != AT_FDCWD || *flags != 0) {
        return -EINVAL;
    }

skip_check:
    filename = *filename_ptr;
    ksu_handle_execveat_init(filename_ptr, argv, envp);

#ifdef KSU_COMPAT_USE_STATIC_KEY
    if (static_branch_unlikely(&ksud_execve_key)) {
        ksu_handle_execveat_ksud((char *)filename, argv, envp, flags);
    }
#else
    if (unlikely(ksud_execve_key)) {
        ksu_handle_execveat_ksud((char *)filename, argv, envp, flags);
    }
#endif

    if (ksu_get_uid_t(current_uid()) == 0) {
        pending_root_execve =
            ksu_sulog_capture_root_execve_manual(filename, *((struct user_arg_ptr *)argv), GFP_KERNEL);
    }

    int ret = do_ksu_handle_execveat_sucompat(fd, filename, argv);

    // record sulog!
    ksu_sulog_emit_pending(pending_root_execve, ret, GFP_KERNEL);

    return ret;
}

int ksu_handle_execveat(int *fd, struct filename **filename_ptr, void *argv, void *envp, int *flags)
{
    struct filename *filename;
    filename = *filename_ptr;
    if (IS_ERR(filename)) {
        return -EINVAL;
    }

    return ksu_handle_execve_common(fd, &filename->name, argv, envp, flags);
}

int ksu_handle_post_execveat(int *fd, struct filename **filename_ptr, void *argv, void *envp, int *flags, int *retval)
{
    struct filename *filename;
    filename = *filename_ptr;
    if (IS_ERR(filename)) {
        return -EINVAL;
    }

    return ksu_handle_post_execve_common(fd, &filename->name, argv, envp, flags, retval);
}

// compat for check in hook
#endif

int ksu_handle_faccessat(int *dfd, const char __user **filename_user, int *mode, int *__unused_flags)
{
    char path[sizeof(su_path) + 1] = { 0 };
    const struct cred *old_cred;

    if (ksu_is_current_proc_unprivillege()) {
        return 0;
    }

#ifdef KSU_COMPAT_USE_STATIC_KEY
    if (!static_branch_unlikely(&ksu_su_compat_enabled)) {
        return 0;
    }
#else
    if (!ksu_su_compat_enabled) {
        return 0;
    }
#endif

    if (!ksu_is_allow_uid_for_current(ksu_get_uid_t(current_uid())))
        return 0;

    ksu_strncpy_from_user_nofault(path, *filename_user, sizeof(path));

    if (unlikely(!memcmp(path, su_path, sizeof(su_path)))) {
        old_cred = override_creds(ksu_cred);
        if (is_ksud_exists()) {
            pr_info("ksu_handle_faccessat su->sh!\n");
            *filename_user = sh_user_path();
        } else {
            pr_info("no ksud found, don't process faccessat for su!");
        }

        revert_creds(old_cred);
    }

    return 0;
}

int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags)
{
    const struct cred *old_cred;
    char path[sizeof(su_path) + 1] = { 0 };

    if (ksu_is_current_proc_unprivillege()) {
        return 0;
    }

#ifdef KSU_COMPAT_USE_STATIC_KEY
    // Yep, maybe someusers love turn off sucompat <- idk how they managed to keep using it
    // But for mostly users, sucompat is enabled, so unlikely here
    if (!static_branch_unlikely(&ksu_su_compat_enabled)) {
        return 0;
    }
#else
    if (!ksu_su_compat_enabled) {
        return 0;
    }
#endif

    if (unlikely(!filename_user)) {
        return 0;
    }

    if (!ksu_is_allow_uid_for_current(ksu_get_uid_t(current_uid())))
        return 0;

    ksu_strncpy_from_user_nofault(path, *filename_user, sizeof(path));

    if (unlikely(!memcmp(path, su_path, sizeof(su_path)))) {
        old_cred = override_creds(ksu_cred);
        if (is_ksud_exists()) {
            pr_info("ksu_handle_stat su->sh!\n");
            *filename_user = sh_user_path();
        } else {
            pr_info("no ksud found, don't process stat for su!");
        }

        revert_creds(old_cred);
    }

    return 0;
}

// dead code: devpts handling
int __maybe_unused ksu_handle_devpts(struct inode *inode)
{
    return 0;
}

// sucompat: permitted process can execute 'su' to gain root access.
void __init ksu_sucompat_init()
{
    if (ksu_register_feature_handler(&su_compat_handler)) {
        pr_err("Failed to register su_compat feature handler\n");
    }
}

void __exit ksu_sucompat_exit()
{
    ksu_unregister_feature_handler(KSU_FEATURE_SU_COMPAT);
}
