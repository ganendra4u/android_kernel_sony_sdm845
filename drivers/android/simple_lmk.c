// SPDX-License-Identifier: GPL-2.0
/*
 * Simple Low Memory Killer for Android
 * Copyright (C) 2019-2023 Sultan Alsawaf <sultan@kerneltoast.com>.
 * Adapted for global reclaim with memory cgroups and the native OOM killer.
 */

#define pr_fmt(fmt) "simple_lmk: " fmt

#include <linux/freezer.h>
#include <linux/kthread.h>
#include <linux/mm.h>
#include <linux/moduleparam.h>
#include <linux/oom.h>
#include <linux/ratelimit.h>
#include <linux/simple_lmk.h>
#include <linux/sizes.h>
#include <linux/sort.h>
#include <linux/vmpressure.h>

#define MIN_FREE_PAGES (CONFIG_ANDROID_SIMPLE_LMK_MINFREE * SZ_1M / PAGE_SIZE)
#define MAX_VICTIMS 1024
#define RECLAIM_EXPIRES msecs_to_jiffies(CONFIG_ANDROID_SIMPLE_LMK_TIMEOUT_MSEC)

struct victim_info {
	struct task_struct *tsk;
	struct mm_struct *mm;
	unsigned long size;
	short adj;
};

/* Preallocate everything used in reclaim. Only the worker selects victims. */
static struct victim_info victims[MAX_VICTIMS];
static struct task_struct *task_bucket[OOM_SCORE_ADJ_MAX + 1];
static DECLARE_WAIT_QUEUE_HEAD(oom_waitq);
static atomic_t needs_reclaim = ATOMIC_INIT(0);
static atomic_t reclaimers = ATOMIC_INIT(0);
static bool active;

/* Only this small completion list is shared with the exit path. */
static DEFINE_SPINLOCK(mm_free_lock);
static struct mm_struct *waiting[MAX_VICTIMS];
static int nr_waiting;
static DECLARE_WAIT_QUEUE_HEAD(reclaim_done);

static int victim_cmp(const void *a, const void *b)
{
	const struct victim_info *lhs = a, *rhs = b;

	return (lhs->size < rhs->size) - (lhs->size > rhs->size);
}

static bool eligible(struct task_struct *tsk, short adj)
{
	return adj > 0 && adj <= OOM_SCORE_ADJ_MAX && !is_global_init(tsk) &&
	       !(tsk->flags & PF_KTHREAD) && !tsk_is_oom_victim(tsk) &&
	       !(READ_ONCE(tsk->signal->flags) &
		 (SIGNAL_GROUP_EXIT | SIGNAL_GROUP_COREDUMP));
}

static int find_victims(void)
{
	int i, min_adj = OOM_SCORE_ADJ_MAX, max_adj = 0, count = 0;
	unsigned long pages = 0;
	struct task_struct *tsk;

	rcu_read_lock();
	for_each_process(tsk) {
		short adj = READ_ONCE(tsk->signal->oom_score_adj);

		if (!eligible(tsk, adj))
			continue;
		tsk->simple_lmk_next = task_bucket[adj];
		task_bucket[adj] = tsk;
		max_adj = max_t(int, max_adj, adj);
		min_adj = min_t(int, min_adj, adj);
	}

	/* Least important first, largest resident set first within each adj. */
	for (i = max_adj; i >= min_adj; i--) {
		int first = count;

		for (tsk = task_bucket[i]; tsk; tsk = tsk->simple_lmk_next) {
			struct task_struct *t = find_lock_task_mm(tsk);
			struct victim_info *v = &victims[count];

			if (!t)
				continue;
			v->size = get_mm_rss(t->mm);
			if (!v->size || (t->flags & PF_EXITING)) {
				task_unlock(t);
				continue;
			}
			/* Keep identities stable without blocking exit_mmap. */
			get_task_struct(t);
			atomic_inc(&t->mm->mm_count);
			v->mm = t->mm;
			v->tsk = t;
			v->adj = i;
			task_unlock(t);
			pages += v->size;
			if (++count == MAX_VICTIMS)
				break;
		}
		if (count - first > 1)
			sort(&victims[first], count - first, sizeof(*victims),
			     victim_cmp, NULL);
		if (count == MAX_VICTIMS || pages >= MIN_FREE_PAGES)
			break;
	}
	memset(task_bucket, 0, sizeof(task_bucket));
	rcu_read_unlock();
	return count;
}

void simple_lmk_mm_freed(struct mm_struct *mm)
{
	int i;

	if (!READ_ONCE(nr_waiting))
		return;
	spin_lock(&mm_free_lock);
	/* Several thread groups can share the same mm via CLONE_VM. */
	for (i = nr_waiting - 1; i >= 0; i--) {
		if (waiting[i] != mm)
			continue;
		WRITE_ONCE(nr_waiting, nr_waiting - 1);
		waiting[i] = waiting[nr_waiting];
		if (!nr_waiting)
			wake_up(&reclaim_done);
	}
	spin_unlock(&mm_free_lock);
}

static bool kill_victim(struct victim_info *v)
{
	struct task_struct *t = v->tsk;
	short adj;
	bool killed = false;

	task_lock(t);
	adj = READ_ONCE(t->signal->oom_score_adj);
	/* An exec or promotion to the foreground invalidates our snapshot. */
	if (t->mm != v->mm || adj < v->adj || !eligible(t, adj) ||
	    (t->flags & PF_EXITING) || fatal_signal_pending(t))
		goto out;
	if (do_send_sig_info(SIGKILL, SEND_SIG_FORCED, t, true))
		goto out;

	/* exit_mm() cannot detach this mm until we drop task_lock(). */
	spin_lock(&mm_free_lock);
	waiting[nr_waiting] = v->mm;
	WRITE_ONCE(nr_waiting, nr_waiting + 1);
	spin_unlock(&mm_free_lock);
	pr_info("Killing %s (%d) with adj %d to free %lu KiB\n",
		t->comm, task_pid_nr(t), adj, v->size << (PAGE_SHIFT - 10));
	killed = true;
out:
	task_unlock(t);
	if (killed) {
		struct task_struct *thread;

		/* TIF_MEMDIE is owned by the native OOM victim accounting. */
		rcu_read_lock();
		for_each_thread(t, thread)
			__thaw_task(thread);
		rcu_read_unlock();
	}
	return killed;
}

static void scan_and_kill(void)
{
	unsigned long pages = 0;
	int i, count;

	/* Defer to any native OOM selection already in progress. */
	if (!mutex_trylock(&oom_lock))
		return;
	count = find_victims();
	for (i = 0; i < count; i++) {
		struct victim_info *v = &victims[i];

		if (pages < MIN_FREE_PAGES && READ_ONCE(active) &&
		    kill_victim(v))
			pages += v->size;
		mmdrop(v->mm);
		put_task_struct(v->tsk);
	}
	mutex_unlock(&oom_lock);
	if (!wait_event_timeout(reclaim_done, !READ_ONCE(nr_waiting),
				RECLAIM_EXPIRES)) {
		pr_info_ratelimited("Timeout waiting for victims to exit\n");
		spin_lock(&mm_free_lock);
		WRITE_ONCE(nr_waiting, 0);
		spin_unlock(&mm_free_lock);
	}
}

static int simple_lmk_reclaim_thread(void *data)
{
	static const struct sched_param param = { .sched_priority = 1 };

	sched_setscheduler_nocheck(current, SCHED_FIFO, &param);
	set_freezable();
	for (;;) {
		wait_event_freezable(oom_waitq, atomic_read(&needs_reclaim) ||
				     kthread_should_stop());
		if (kthread_should_stop())
			return 0;
		if (READ_ONCE(active) &&
		    si_mem_available() < (long)MIN_FREE_PAGES)
			scan_and_kill();
		atomic_set(&needs_reclaim, 0);
		wake_up_all(&reclaim_done);
	}
}

void simple_lmk_wait_for_reclaim(void)
{
	if (!atomic_read(&needs_reclaim) || (current->flags & PF_EXITING) ||
	    tsk_is_oom_victim(current))
		return;

	/* SIGKILL must also wake an allocator selected by the worker. */
	wait_event_interruptible_timeout(reclaim_done,
			!atomic_read(&needs_reclaim), RECLAIM_EXPIRES);
}

/*
 * Count ordinary global direct reclaim, including tasks throttled by kswapd.
 * Local memcg reclaim and costly allocation failures cannot arm this path.
 */
void simple_lmk_reclaim_begin(int order)
{
	if (order <= PAGE_ALLOC_COSTLY_ORDER)
		atomic_inc(&reclaimers);
}

void simple_lmk_reclaim_end(int order)
{
	if (order <= PAGE_ALLOC_COSTLY_ORDER)
		atomic_dec(&reclaimers);
}

static int simple_lmk_vmpressure_cb(struct notifier_block *nb,
				    unsigned long pressure, void *data)
{
	if (pressure == 100 && READ_ONCE(active) && atomic_read(&reclaimers) &&
	    !atomic_cmpxchg(&needs_reclaim, 0, 1))
		wake_up(&oom_waitq);
	return NOTIFY_OK;
}

static struct notifier_block vmpressure_notif = {
	.notifier_call = simple_lmk_vmpressure_cb,
	.priority = INT_MAX,
};

static int __init simple_lmk_init(void)
{
	struct task_struct *thread;
	int ret;

	thread = kthread_run(simple_lmk_reclaim_thread, NULL, "simple_lmkd");
	if (IS_ERR(thread))
		return PTR_ERR(thread);
	ret = vmpressure_notifier_register(&vmpressure_notif);
	if (ret)
		kthread_stop(thread);
	return ret;
}
late_initcall(simple_lmk_init);

/*
 * Android lmkd writes both lists, or zeros them to use its own policy.
 * Simple LMK uses live oom_score_adj values and the configured reclaim goal.
 */
static int simple_lmk_set_minfree(const char *val,
				  const struct kernel_param *kp)
{
	char buf[128], *p = buf, *token;
	bool enable = false;

	/* Match lmkd's target buffer, including during early boot. */
	if (strlcpy(buf, val, sizeof(buf)) >= sizeof(buf))
		return -E2BIG;
	while ((token = strsep(&p, ","))) {
		unsigned int pages;
		int ret;

		ret = kstrtouint(token, 10, &pages);
		if (ret)
			return ret;
		enable |= pages != 0;
	}
	WRITE_ONCE(active, enable);
	return 0;
}

static const struct kernel_param_ops simple_lmk_minfree_ops = {
	.set = simple_lmk_set_minfree,
};
static short lmk_adj[16];
#undef MODULE_PARAM_PREFIX
#define MODULE_PARAM_PREFIX "lowmemorykiller."
module_param_cb(minfree, &simple_lmk_minfree_ops, NULL, 0200);
module_param_array_named(adj, lmk_adj, short, NULL, 0200);
module_param_named(active, active, bool, 0444);
