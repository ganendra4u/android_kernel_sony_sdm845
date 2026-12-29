/* SPDX-License-Identifier: GPL-2.0 */
/* Copyright (C) 2019-2020 Sultan Alsawaf <sultan@kerneltoast.com>. */
#ifndef _LINUX_SIMPLE_LMK_H
#define _LINUX_SIMPLE_LMK_H

struct mm_struct;

#ifdef CONFIG_ANDROID_SIMPLE_LMK
void simple_lmk_mm_freed(struct mm_struct *mm);
void simple_lmk_reclaim_begin(int order);
void simple_lmk_reclaim_end(int order);
void simple_lmk_wait_for_reclaim(void);
#else
static inline void simple_lmk_mm_freed(struct mm_struct *mm) { }
static inline void simple_lmk_reclaim_begin(int order) { }
static inline void simple_lmk_reclaim_end(int order) { }
static inline void simple_lmk_wait_for_reclaim(void) { }
#endif

#endif
