#include <linux/version.h>
#include <linux/security.h>
#include <linux/init.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/key.h>
#include <linux/string.h>
#include <linux/kernel.h>
#include <linux/uidgid.h>

#include "runtime/ksud_boot.h"
#include "manager/throne_tracker.h"
#include "compat/kernel_compat.h"
#include "ksu.h"
#include "klog.h"

#ifdef CONFIG_KSU_MANUAL_HOOK_AUTO_SETUID_HOOK
#include "setuid_hook.h"

static int ksu_task_fix_setuid(struct cred *new, const struct cred *old, int flags)
{
    uid_t new_uid = ksu_get_uid_t(new->uid);
    uid_t old_uid = ksu_get_uid_t(old->uid);

    return ksu_handle_setuid(new_uid, old_uid);
}
#endif

#ifdef CONFIG_KSU_MANUAL_HOOK_AUTO_INITRC_HOOK
#ifdef KSU_COMPAT_USE_STATIC_KEY
extern struct static_key_true ksu_init_rc_hook;
#else
extern bool ksu_init_rc_hook __read_mostly;
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 2, 0) && !defined(KSU_COMPAT_HAS_LIST_OF_LSM_HOOKS)
#include <linux/stop_machine.h>

static int ksu_unregister_file_permission(void *data);
#endif

static int ksu_file_permission(struct file *file, int mask)
{
#ifdef KSU_COMPAT_USE_STATIC_KEY
    if (static_branch_unlikely(&ksu_init_rc_hook))
        ksu_handle_initrc(file);
#else
    if (unlikely(ksu_init_rc_hook))
        ksu_handle_initrc(file);
    else {
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 2, 0) && !defined(KSU_COMPAT_HAS_LIST_OF_LSM_HOOKS)
        // 4.2- always don't have static key
        // static key since 4.3
        // there really unregister file_permission
        stop_machine(ksu_unregister_file_permission, NULL, NULL);
#endif
    }
#endif

    return 0;
}
#endif

static int ksu_inode_rename(struct inode *old_inode, struct dentry *old_dentry, struct inode *new_inode,
                            struct dentry *new_dentry)
{
    ksu_handle_rename(old_dentry, new_dentry);

    return 0;
}

#ifdef KSU_COMPAT_NO_POST_EXECVE_HOOK
#include <linux/binfmts.h>
#include "feature/sucompat.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 7, 0) ||                                                                   \
    defined(KSU_COMPAT_CONSTIFY_BPRM_PARAMETER_IN_SECURITY_BPRM_COMMITTED_CREDS)
static void ksu_handle_bprm_committed_creds(const struct linux_binprm *bprm)
#else
static void ksu_handle_bprm_committed_creds(struct linux_binprm *bprm)
#endif
{
    ksu_handle_post_execve_common(NULL, NULL, NULL, NULL, NULL, NULL);
}
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0) || defined(KSU_COMPAT_KEY_NEED_PERM_AS_ENUM)
static int ksu_handle_key_permission(key_ref_t key_ref, const struct cred *cred, enum key_need_perm need_perm)
#else
static int ksu_handle_key_permission(key_ref_t key_ref, const struct cred *cred, unsigned perm)
#endif
{
    if (init_session_keyring != NULL) {
        return 0;
    }
    if (strcmp(current->comm, "init")) {
        // we are only interested in `init` process
        return 0;
    }
    init_session_keyring = ksu_get_session_keyring(cred);
    setup_ksu_cred_session_keyring();
    return 0;
}

#include <linux/lsm_hooks.h>

static struct security_hook_list ksu_hooks[] = {
    LSM_HOOK_INIT(inode_rename, ksu_inode_rename),
#ifdef CONFIG_KSU_MANUAL_HOOK_AUTO_SETUID_HOOK
    LSM_HOOK_INIT(task_fix_setuid, ksu_task_fix_setuid),
#endif

#ifdef CONFIG_KSU_MANUAL_HOOK_AUTO_INITRC_HOOK
    LSM_HOOK_INIT(file_permission, ksu_file_permission),
#endif

#ifdef KSU_COMPAT_NO_POST_EXECVE_HOOK
    LSM_HOOK_INIT(bprm_committed_creds, ksu_handle_bprm_committed_creds),
#endif

    LSM_HOOK_INIT(key_permission, ksu_handle_key_permission),
};

void __init ksu_lsm_hook_built_in_init(void)
{
    if (ARRAY_SIZE(ksu_hooks) == 0)
        return;

    // https://github.com/torvalds/linux/commit/d69dece5f5b6bc7a5e39d2b6136ddc69469331fe
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0) || defined(KSU_COMPAT_REQUIRE_PROVIDE_LSM_NAME)
    security_add_hooks(ksu_hooks, ARRAY_SIZE(ksu_hooks), "ksu");
#else
    // https://elixir.bootlin.com/linux/v4.10.17/source/include/linux/lsm_hooks.h#L1892
    security_add_hooks(ksu_hooks, ARRAY_SIZE(ksu_hooks));
#endif
}
