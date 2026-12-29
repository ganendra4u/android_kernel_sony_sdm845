#ifndef __KSU_H_KSU_SETUID_HOOK
#define __KSU_H_KSU_SETUID_HOOK

#include <linux/init.h>
#include <linux/types.h>


int ksu_handle_setuid(uid_t new_uid, uid_t old_uid);

#endif