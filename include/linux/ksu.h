/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_KSU_H
#define _LINUX_KSU_H

#ifdef CONFIG_KSU_MANUAL_HOOK
struct filename;
struct stat;
struct stat64;

int ksu_handle_execveat(int *fd, struct filename **name, void *argv,
			void *envp, int *flags);
int ksu_handle_faccessat(int *dfd, const char __user **name, int *mode,
			 int *flags);
int ksu_handle_stat(int *dfd, const char __user **name, int *flags);
void ksu_handle_newfstat_ret(unsigned int *fd, struct stat __user **buf);
void ksu_handle_fstat64_ret(unsigned long *fd, struct stat64 __user **buf);
int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd,
			  void __user **arg);
#endif

#endif
