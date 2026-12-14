// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2019-2023 Sultan Alsawaf <sultan@kerneltoast.com>.
 */

#define pr_fmt(fmt) "simple_lmk: " fmt

#include <linux/delay.h>
#include <linux/freezer.h>
#include <linux/kthread.h>
#include <linux/mm.h>
#include <linux/mmu_notifier.h>
#include <linux/moduleparam.h>
#include <linux/oom.h>
#include <linux/ratelimit.h>
#include <linux/sched.h>
#include <linux/simple_lmk.h>
#include <linux/sort.h>
#include <linux/vmpressure.h>

/* Kill up to this many victims per reclaim */
#define MAX_VICTIMS 1024

/* Reclaim target in MiB and timing values in milliseconds. */
int slmk_minfree = 128;
int slmk_timeout_ms = 100;
int slmk_delay_ms = 40;

/* Minimum VM pressure level that triggers reclaim. */
int slmk_pressure_level = 98;

struct victim_info {
	struct task_struct *tsk;
	struct mm_struct *mm;
	unsigned long size;
};

static struct victim_info victims[MAX_VICTIMS] __cacheline_aligned_in_smp;
static struct task_struct *task_bucket[OOM_SCORE_ADJ_MAX + 1]
	__cacheline_aligned;
static DECLARE_WAIT_QUEUE_HEAD(oom_waitq);
static DECLARE_WAIT_QUEUE_HEAD(reaper_waitq);
static DECLARE_COMPLETION(reclaim_done);
static DEFINE_SPINLOCK(mm_free_lock);
static int nr_victims;
static bool reclaim_active;
static atomic_t needs_reclaim = ATOMIC_INIT(0);
static atomic_t needs_reap = ATOMIC_INIT(0);
static int nr_killed;
static bool no_victims;

bool simple_lmk_reclaim_pending(void)
{
	return atomic_read(&needs_reclaim) && !READ_ONCE(no_victims);
}

static int victim_cmp(const void *lhs_ptr, const void *rhs_ptr)
{
	const struct victim_info *lhs = (typeof(lhs))lhs_ptr;
	const struct victim_info *rhs = (typeof(rhs))rhs_ptr;

	return (rhs->size > lhs->size) - (rhs->size < lhs->size);
}

static void victim_swap(void *lhs_ptr, void *rhs_ptr, int size)
{
	struct victim_info *lhs = (typeof(lhs))lhs_ptr;
	struct victim_info *rhs = (typeof(rhs))rhs_ptr;

	swap(*lhs, *rhs);
}

static unsigned long get_total_mm_pages(struct mm_struct *mm)
{
	unsigned long pages = 0;
	int i;

	for (i = 0; i < NR_MM_COUNTERS; i++)
		pages += get_mm_counter(mm, i);

	return pages;
}

static unsigned long find_victims(int *vindex, unsigned long min_free_pages)
{
	short i, min_adj = SHRT_MAX, max_adj = 0;
	unsigned long pages_found = 0;
	struct task_struct *tsk;

	rcu_read_lock();
	for_each_process(tsk) {
		struct signal_struct *sig;
		short adj;

		/*
		 * Search for eligible tasks with a non-negative adj.
		 * Although oom_score_adj can still be changed
		 * while this code runs, it doesn't really matter; we just need
		 * a snapshot of the task's adj.
		 */
		sig = tsk->signal;
		adj = READ_ONCE(sig->oom_score_adj);
		if (adj < 0 || adj > OOM_SCORE_ADJ_MAX || is_global_init(tsk) ||
		    in_vfork(tsk) ||
		    (tsk->flags & PF_KTHREAD) || tsk_is_oom_victim(tsk) ||
		    sig->flags & (SIGNAL_GROUP_EXIT | SIGNAL_GROUP_COREDUMP) ||
		    (thread_group_empty(tsk) && tsk->flags & PF_EXITING))
			continue;

		/* Store the task in a linked-list bucket based on its adj */
		tsk->simple_lmk_next = task_bucket[adj];
		task_bucket[adj] = tsk;

		/* Track the min and max adjs to speed up the loop below */
		if (adj > max_adj)
			max_adj = adj;
		if (adj < min_adj)
			min_adj = adj;
	}

	/* Start searching for victims from the highest adj (least important) */
	for (i = max_adj; i >= min_adj; i--) {
		int old_vindex;

		tsk = task_bucket[i];
		if (!tsk)
			continue;

		/* Clear out this bucket for the next time reclaim is done */
		task_bucket[i] = NULL;

		/* Iterate through every task with this adj */
		old_vindex = *vindex;
		do {
			struct task_struct *vtsk;

			vtsk = find_lock_task_mm(tsk);
			if (!vtsk)
				continue;

			/* Keep references instead of nesting task locks. */
			get_task_struct(vtsk);
			atomic_inc(&vtsk->mm->mm_users);
			victims[*vindex].tsk = vtsk;
			victims[*vindex].mm = vtsk->mm;
			victims[*vindex].size = get_total_mm_pages(vtsk->mm);
			task_unlock(vtsk);

			/* Count the number of pages that have been found */
			pages_found += victims[*vindex].size;

			/* Make sure there's space left in the victim array */
			if (++*vindex == MAX_VICTIMS)
				break;
		} while ((tsk = tsk->simple_lmk_next));

		/* Go to the next bucket if nothing was found */
		if (*vindex == old_vindex)
			continue;

		/*
		 * Sort the victims in descending order of size to prioritize
		 * killing the larger ones first.
		 */
		sort(&victims[old_vindex], *vindex - old_vindex,
		     sizeof(*victims), victim_cmp, victim_swap);

		/* Stop when we are out of space or have enough pages found */
		if (*vindex == MAX_VICTIMS || pages_found >= min_free_pages) {
			/* Zero out any remaining buckets we didn't touch */
			if (i > min_adj)
				memset(&task_bucket[min_adj], 0,
				       (i - min_adj) * sizeof(*task_bucket));
			break;
		}
	}
	rcu_read_unlock();

	return pages_found;
}

static int process_victims(int vlen, unsigned long min_free_pages)
{
	unsigned long pages_found = 0;
	int i, nr_to_kill = 0;

	/*
	 * Calculate the number of tasks that need to be killed and quickly
	 * release the references to those that'll live.
	 */
	for (i = 0; i < vlen; i++) {
		struct victim_info *victim = &victims[i];

		if (pages_found >= min_free_pages) {
			mmput_async(victim->mm);
			put_task_struct(victim->tsk);
		} else {
			pages_found += victim->size;
			nr_to_kill++;
		}
	}

	return nr_to_kill;
}

static void set_task_rt_prio(struct task_struct *tsk, int priority)
{
	const struct sched_param rt_prio = {
		.sched_priority = priority
	};

	sched_setscheduler_nocheck(tsk, SCHED_RR, &rt_prio);
}

/* Never unmap a live process's memory through a separate CLONE_VM group. */
static bool shared_mm(struct task_struct *tsk, struct mm_struct *mm)
{
	struct task_struct *p;

	/* One reference for the task and one for our snapshot. */
	if (atomic_read(&mm->mm_users) <= 2)
		return false;

	for_each_process(p) {
		if (!(p->flags & PF_KTHREAD) && !same_thread_group(tsk, p) &&
		    process_shares_mm(p, mm))
			return true;
	}
	return false;
}

static bool kill_victim(struct victim_info *victim)
{
	struct task_struct *t, *tsk = victim->tsk;
	struct mm_struct *mm = victim->mm;
	const unsigned int exiting = SIGNAL_GROUP_EXIT | SIGNAL_GROUP_COREDUMP;
	bool killed = false;

	/*
	 * Recheck eligibility. Serialize with copy_process() so a CLONE_VM
	 * child cannot appear between the shared-mm check and SIGKILL.
	 */
	read_lock(&tasklist_lock);
	task_lock(tsk);
	if (tsk->mm != mm || tsk_is_oom_victim(tsk) || in_vfork(tsk) ||
	    READ_ONCE(tsk->signal->oom_score_adj) < 0 ||
	    (READ_ONCE(tsk->signal->flags) & exiting) ||
	    test_bit(MMF_OOM_SKIP, &mm->flags) || shared_mm(tsk, mm))
		goto unlock;

	if (do_send_sig_info(SIGKILL, SEND_SIG_FORCED, tsk, true))
		goto unlock;

	/* Pair TIF_MEMDIE with exit_oom_victim() in this kernel. */
	mark_oom_victim(tsk);
	killed = true;
unlock:
	task_unlock(tsk);
	read_unlock(&tasklist_lock);
	if (!killed)
		return false;

	pr_info("Killing %s with adj %d to free %lu KiB\n", tsk->comm,
		tsk->signal->oom_score_adj, victim->size << (PAGE_SHIFT - 10));

	/* Any thread in this group could be the last to drop the mm. */
	rcu_read_lock();
	for_each_thread(tsk, t) {
		if (READ_ONCE(t->prio) >= MAX_RT_PRIO &&
		    !(t->flags & PF_EXITING))
			set_task_rt_prio(t, 1);
		__thaw_task(t);
	}
	rcu_read_unlock();
	return true;
}

static void scan_and_kill(void)
{
	/* Keep each round consistent if userspace changes the parameters. */
	unsigned long min_free_pages =
		(unsigned long)READ_ONCE(slmk_minfree) * SZ_1M / PAGE_SIZE;
	unsigned long reclaim_expires =
		msecs_to_jiffies(READ_ONCE(slmk_timeout_ms));
	unsigned int delay = READ_ONCE(slmk_delay_ms);
	int i, nr_to_kill, nr_found = 0, killed = 0;
	unsigned long pages_found;

	/*
	 * Reset nr_victims so the reaper thread and simple_lmk_mm_freed() are
	 * aware that the victims array is no longer valid.
	 */
	spin_lock(&mm_free_lock);
	nr_victims = 0;
	spin_unlock(&mm_free_lock);

	/* Populate the victims array with tasks sorted by adj and then size */
	if (!simple_lmk_lock_oom())
		return;
	pages_found = find_victims(&nr_found, min_free_pages);

	/* Minimize the number of victims if we found more pages than needed */
	if (pages_found > min_free_pages) {
		/* First round of processing to weed out unneeded victims */
		nr_to_kill = process_victims(nr_found, min_free_pages);

		/*
		 * Try to kill as few of the chosen victims as possible by
		 * sorting the chosen victims by size, which means larger
		 * victims that have a lower adj can be killed in place of
		 * smaller victims with a high adj.
		 */
		sort(victims, nr_to_kill, sizeof(*victims), victim_cmp,
		     victim_swap);

		/* Second round of processing to finally select the victims */
		nr_to_kill = process_victims(nr_to_kill, min_free_pages);
	} else {
		/* Too few pages found, so all the victims need to be killed */
		nr_to_kill = nr_found;
	}

	/* Keep the mm references until the final array has been published. */
	for (i = 0; i < nr_to_kill; i++) {
		struct victim_info *victim = &victims[i];
		struct mm_struct *mm = victim->mm;

		if (kill_victim(victim)) {
			victims[killed].mm = mm;
			victims[killed].size = get_mm_counter(mm, MM_ANONPAGES);
			killed++;
		} else {
			mmput_async(mm);
		}
		put_task_struct(victim->tsk);
	}
	WRITE_ONCE(no_victims, !killed);
	mutex_unlock(&oom_lock);
	if (!killed) {
		pr_err_ratelimited("No processes available to kill!\n");
		return;
	}

	/* Reap the victims with the largest anonymous mappings first. */
	sort(victims, killed, sizeof(*victims), victim_cmp, victim_swap);
	spin_lock(&mm_free_lock);
	nr_victims = killed;
	reclaim_active = true;
	spin_unlock(&mm_free_lock);
	for (i = 0; i < killed; i++)
		mmput_async(victims[i].mm);
	atomic_set(&needs_reap, 1);
	wake_up(&reaper_waitq);

	/* Wait until all the victims die or until the timeout is reached */
	if (!wait_for_completion_timeout(&reclaim_done, reclaim_expires))
		pr_info("Timeout hit waiting for victims to die, proceeding\n");
	else if (delay)
		msleep(delay);

	/* Clean up for future reclaims but let the reaper thread keep going */
	spin_lock(&mm_free_lock);
	reinit_completion(&reclaim_done);
	reclaim_active = false;
	nr_killed = 0;
	spin_unlock(&mm_free_lock);
}

static int simple_lmk_reclaim_thread(void *data)
{
	/* Use maximum RT priority */
	set_task_rt_prio(current, MAX_RT_PRIO - 1);
	set_freezable();

	while (1) {
		if (wait_event_freezable(oom_waitq,
					 atomic_read(&needs_reclaim)))
			continue;
		scan_and_kill();
		atomic_set(&needs_reclaim, 0);
	}

	return 0;
}

static struct mm_struct *next_reap_victim(void)
{
	struct mm_struct *mm = NULL;
	bool should_retry = false;
	int i;

	/* Exclude simple_lmk_mm_freed() while acquiring mmap_sem. */
	spin_lock(&mm_free_lock);
	for (i = 0; i < nr_victims; i++, mm = NULL) {
		/* Check if this victim is alive and hasn't been reaped yet */
		mm = victims[i].mm;
		if (!mm || test_bit(MMF_OOM_SKIP, &mm->flags))
			continue;

		/* Do a trylock so the reaper thread doesn't sleep */
		if (!down_read_trylock(&mm->mmap_sem)) {
			should_retry = true;
			continue;
		}

		/* Skip any mm with notifiers for now since they can sleep */
		if (mm_has_notifiers(mm)) {
			up_read(&mm->mmap_sem);
			should_retry = true;
			continue;
		}

		/*
		 * Check MMF_OOM_SKIP again under the lock in case this mm was
		 * reaped by exit_mmap() and then had its page tables destroyed.
		 * No mmgrab() is needed because the reclaim thread sets
		 * MMF_OOM_VICTIM under task_lock() for the mm's task, which
		 * guarantees that MMF_OOM_VICTIM is always set before the
		 * victim mm can enter exit_mmap(). Therefore, an mmap read lock
		 * is sufficient to keep the mm struct itself from being freed.
		 */
		if (!test_bit(MMF_OOM_SKIP, &mm->flags))
			break;
		up_read(&mm->mmap_sem);
	}

	if (!mm) {
		if (should_retry && reclaim_active)
			/* Return ERR_PTR(-EAGAIN) to try reaping again later */
			mm = ERR_PTR(-EAGAIN);
		else if (!reclaim_active)
			/*
			 * Nothing left to reap, so stop simple_lmk_mm_freed()
			 * from iterating over the victims array since reclaim
			 * is no longer active. Return NULL to stop reaping.
			 */
			nr_victims = 0;
	}
	spin_unlock(&mm_free_lock);

	return mm;
}

static void reap_victims(void)
{
	struct mm_struct *mm;

	while ((mm = next_reap_victim())) {
		if (IS_ERR(mm)) {
			/* Wait one jiffy before trying to reap again */
			schedule_timeout_uninterruptible(1);
			continue;
		}

		/* exit_mmap() still needs to synchronize on mmap_sem. */
		__oom_reap_task_mm(mm);
		set_bit(MMF_OOM_SKIP, &mm->flags);
		up_read(&mm->mmap_sem);
	}
}

static int simple_lmk_reaper_thread(void *data)
{
	/* Use a lower priority than the reclaim thread */
	set_task_rt_prio(current, MAX_RT_PRIO - 2);
	set_freezable();

	while (1) {
		wait_event_freezable(reaper_waitq,
				     atomic_cmpxchg_relaxed(&needs_reap, 1, 0));
		reap_victims();
	}

	return 0;
}

void simple_lmk_mm_freed(struct mm_struct *mm)
{
	int i;

	/*
	 * Victims are guaranteed to have MMF_OOM_SKIP set after exit_mmap()
	 * finishes. Use this to ignore unrelated dying processes.
	 */
	if (!test_bit(MMF_OOM_SKIP, &mm->flags))
		return;

	spin_lock(&mm_free_lock);
	for (i = 0; i < nr_victims; i++) {
		if (victims[i].mm == mm) {
			/*
			 * Clear out this victim from the victims array and only
			 * increment nr_killed if reclaim is active. If reclaim
			 * isn't active, then clearing out the victim is done
			 * solely for the reaper thread to avoid freed victims.
			 */
			victims[i].mm = NULL;
			if (reclaim_active && ++nr_killed == nr_victims)
				complete(&reclaim_done);
		}
	}
	spin_unlock(&mm_free_lock);
}

static int simple_lmk_vmpressure_cb(struct notifier_block *nb,
				    unsigned long pressure, void *data)
{
	if (pressure >= (unsigned long)READ_ONCE(slmk_pressure_level) &&
	    !atomic_xchg(&needs_reclaim, 1))
		wake_up(&oom_waitq);

	return NOTIFY_OK;
}

static struct notifier_block vmpressure_notif = {
	.notifier_call = simple_lmk_vmpressure_cb,
	.priority = INT_MAX
};

/* Initialize Simple LMK when lmkd in Android writes to the minfree parameter */
static int simple_lmk_init_set(const char *val, const struct kernel_param *kp)
{
	static bool init_done;
	struct task_struct *reaper, *reclaim;
	int ret;

	/* Parameter writes are serialized by kernel_param_lock(). */
	if (init_done)
		return 0;
	if (!kthreadd_task)
		return -EAGAIN;

	reaper = kthread_create(simple_lmk_reaper_thread, NULL,
				"simple_lmkd_reaper");
	if (IS_ERR(reaper))
		return PTR_ERR(reaper);
	reclaim = kthread_create(simple_lmk_reclaim_thread, NULL,
				 "simple_lmkd");
	if (IS_ERR(reclaim)) {
		kthread_stop(reaper);
		return PTR_ERR(reclaim);
	}

	ret = vmpressure_notifier_register(&vmpressure_notif);
	if (ret) {
		kthread_stop(reclaim);
		kthread_stop(reaper);
		return ret;
	}
	wake_up_process(reaper);
	wake_up_process(reclaim);
	init_done = true;
	pr_info("Initialized\n");
	return 0;
}

static const struct kernel_param_ops simple_lmk_init_ops = {
	.set = simple_lmk_init_set
};

/* Needed to prevent Android from thinking there's no LMK and thus rebooting */
#undef MODULE_PARAM_PREFIX
#define MODULE_PARAM_PREFIX "lowmemorykiller."
module_param_cb(minfree, &simple_lmk_init_ops, NULL, 0200);
