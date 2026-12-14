// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2023-2025 Sultan Alsawaf <sultan@kerneltoast.com>.
 *
 * Capacity Aware Superset Scheduler (CASS), adapted for Linux 4.9/CAF.
 * Included by fair.c to share CFS load tracking and capacity helpers.
 * See Documentation/scheduler/sched-cass.txt for sources and porting details.
 */

/**
 * DOC: Capacity Aware Superset Scheduler (CASS) description
 *
 * CASS selects a runqueue by comparing utilization relative to CPU capacity.
 * Utilization is not clipped at capacity, so overloaded CPUs can still be
 * compared fairly. Idle CPUs, synchronous wakes, capacity, idle exit latency
 * and cache affinity provide successively finer placement decisions.
 *
 * Original capacity is used to spread load evenly across performance domains;
 * throttled capacity is also checked to avoid overloading a throttled CPU.
 */

struct cass_cpu_cand {
	int cpu;
	unsigned int exit_lat;
	unsigned long cap;
	unsigned long cap_max;
	unsigned long cap_no_therm;
	unsigned long eff_util;
	unsigned long util;
};

static bool cass_use_walt(void)
{
#ifdef CONFIG_SCHED_WALT
	return !walt_disabled && !sched_disable_window_stats &&
	       sysctl_sched_use_walt_cpu_util &&
	       sysctl_sched_use_walt_task_util;
#else
	return false;
#endif
}

static unsigned long cass_task_util(struct task_struct *p, bool use_walt)
{
#ifdef CONFIG_SCHED_WALT
	if (use_walt)
		return div64_u64(READ_ONCE(p->ravg.demand),
				 sched_ravg_window >> SCHED_CAPACITY_SHIFT);
#endif
	if (sched_feat(UTIL_EST))
		return max(READ_ONCE(p->se.avg.util_avg), _task_util_est(p));
	return READ_ONCE(p->se.avg.util_avg);
}

static void cass_cpu_util(struct cass_cpu_cand *c, bool drop_waker,
			  bool use_walt)
{
	struct rq *rq = cpu_rq(c->cpu);
	unsigned long cap_orig, hard_util;

	/* Keep the sum unclipped, including when it exceeds CPU capacity. */
	c->util = READ_ONCE(rq->cfs.avg.util_avg);
#ifdef CONFIG_SCHED_WALT
	if (use_walt) {
		u64 demand;

		demand = READ_ONCE(rq->cfs.walt_stats.cumulative_runnable_avg);
		c->util = div64_u64(demand,
				   sched_ravg_window >> SCHED_CAPACITY_SHIFT);
	}
#endif

	/* A synchronous waker is expected to give up its CPU shortly. */
	if (drop_waker) {
		unsigned long util = use_walt ? cass_task_util(current, true) :
				     READ_ONCE(current->se.avg.util_avg);

		c->util -= min(c->util, util);
	}

	cap_orig = max(arch_scale_cpu_capacity(NULL, c->cpu), 1UL);
	c->cap_max = (cap_orig * arch_scale_max_freq_capacity(NULL, c->cpu)) >>
		     SCHED_CAPACITY_SHIFT;
	c->cap_max = max(min(c->cap_max, thermal_cap(c->cpu)), 1UL);

	/* PELT reports remaining capacity in this CPU's own units. */
	hard_util = cap_orig - min(cap_orig, scale_rt_capacity(c->cpu));
	c->cap = c->cap_max - min(hard_util, c->cap_max - 1);
	c->cap_no_therm = cap_orig - min(hard_util, cap_orig - 1);
	c->eff_util = hard_util;
}

static unsigned long cass_pelt_util(struct rq *rq, unsigned long util,
				    bool drop_waker)
{
	unsigned long est;

	if (!sched_feat(UTIL_EST))
		return util;

	/* Undo the synchronous waker's util_est_enqueue() contribution. */
	est = READ_ONCE(rq->cfs.avg.util_est.enqueued);
	if (drop_waker)
		est -= min(est, _task_util_est(current) | UTIL_AVG_UNCHANGED);

	return max(util, est);
}

static bool cass_task_fits(unsigned long util, unsigned long capacity)
{
	return (u64)util * capacity_margin <=
	       (u64)capacity * SCHED_CAPACITY_SCALE;
}

/* Returns true if @a is a better CPU than @b. */
static bool cass_cpu_better(const struct cass_cpu_cand *a,
			    const struct cass_cpu_cand *b, unsigned long p_util,
			    unsigned long min_util, int this_cpu, int prev_cpu,
			    bool sync)
{
	unsigned long a_over, b_over;
	bool a_fits, b_fits;

	/* Honor a boost as closely as possible when no CPU can satisfy it. */
	if (a->cap_max < min_util && b->cap_max < min_util &&
	    a->cap_max != b->cap_max)
		return a->cap_max > b->cap_max;

	a_over = a->eff_util / a->cap_max;
	b_over = b->eff_util / b->cap_max;
	if (a_over != b_over)
		return a_over < b_over;

	if (a->eff_util > a->cap_max && b->eff_util > b->cap_max) {
		a_over = div64_ul((u64)a->eff_util * SCHED_CAPACITY_SCALE,
				  a->cap_max);
		b_over = div64_ul((u64)b->eff_util * SCHED_CAPACITY_SCALE,
				  b->cap_max);
		if (a_over != b_over)
			return a_over < b_over;
	}

	a_fits = cass_task_fits(p_util, a->cap_max);
	b_fits = cass_task_fits(p_util, b->cap_max);
	if (a_fits != b_fits)
		return a_fits;

	if (a->util != b->util)
		return a->util < b->util;
	if (!!a->exit_lat != !!b->exit_lat)
		return !!a->exit_lat;
	if (sync && (a->cpu == this_cpu || b->cpu == this_cpu))
		return a->cpu == this_cpu;
	if (a->cap != b->cap)
		return a->cap > b->cap;
	if (a->exit_lat != b->exit_lat)
		return a->exit_lat < b->exit_lat;
	if (a->cpu == prev_cpu || b->cpu == prev_cpu)
		return a->cpu == prev_cpu;

	return cpus_share_cache(a->cpu, prev_cpu) &&
	       !cpus_share_cache(b->cpu, prev_cpu);
}

/* Caller holds rcu_read_lock(), also required by idle_get_state() in 4.9. */
static int cass_best_cpu(struct task_struct *p, int prev_cpu, bool sync,
			 bool rt, bool fork, const struct cpumask *allowed)
{
	struct cass_cpu_cand cands[2], *best = NULL;
	int this_cpu = raw_smp_processor_id();
	bool use_walt = cass_use_walt();
	unsigned long p_util = rt ? 0 : cass_task_util(p, use_walt);
	unsigned long min_util = 0, best_orig = 0;
	bool boost_on_big = task_boost_policy(p) == SCHED_BOOST_ON_BIG;
	bool has_idle = false;
	int cidx = 0, cpu;

#ifdef CONFIG_SCHED_TUNE
	if (!rt && schedtune_task_boost(p) > 0)
		min_util = p_util + schedtune_margin(p_util,
						    schedtune_task_boost(p));
#endif
	for_each_cpu_and(cpu, allowed, cpu_active_mask) {
		struct cass_cpu_cand *curr = &cands[cidx];
		struct cpuidle_state *idle_state;
		struct rq *rq = cpu_rq(cpu);
		unsigned long cap_orig;
		bool drop_waker = sync && cpu == this_cpu &&
				  current->sched_class == &fair_sched_class;

		if (cpu_isolated(cpu) ||
		    !cpumask_test_cpu(cpu, tsk_cpus_allowed(p)))
			continue;

		cap_orig = arch_scale_cpu_capacity(NULL, cpu);
		if (boost_on_big && best) {
			if (cap_orig < best_orig)
				continue;
			if (cap_orig > best_orig) {
				best = NULL;
				has_idle = false;
			}
		}

		curr->cpu = cpu;
		cass_cpu_util(curr, drop_waker, use_walt);
		if (best && curr->cap_max < min_util &&
		    curr->cap_max < best->cap_max)
			continue;

		if ((sync && cpu == this_cpu &&
		     READ_ONCE(rq->nr_running) == 1) ||
		    idle_cpu(cpu)) {
			if (!min_util) {
				if (!has_idle)
					best = NULL;
				has_idle = true;
			}
			curr->exit_lat = 1;
			idle_state = idle_get_state(rq);
			if (idle_state)
				curr->exit_lat += idle_state->exit_latency;
		} else {
			if (has_idle)
				continue;
			curr->exit_lat = 0;
		}

		/*
		 * WALT counts runnable tasks only; a waking task is no longer
		 * in its old runqueue's sum. PELT retains a sleeping task's
		 * measured load on its old CPU. Replace it with the wakeup
		 * estimate, accounting for other runnable tasks' estimates.
		 */
		if (!use_walt) {
			if (!rt && !fork && cpu == task_cpu(p)) {
				unsigned long util;

				util = READ_ONCE(p->se.avg.util_avg);
				curr->util -= min(curr->util, util);
			}
			curr->util = cass_pelt_util(rq, curr->util, drop_waker);
		}
		curr->util += p_util;

		curr->eff_util = max(curr->eff_util + curr->util, min_util);
		curr->util = div64_ul((u64)max(curr->util, min_util) *
				     SCHED_CAPACITY_SCALE, curr->cap_no_therm);

		if (!best || cass_cpu_better(curr, best, p_util, min_util,
					    this_cpu, prev_cpu, sync)) {
			best = curr;
			best_orig = cap_orig;
			cidx ^= 1;
		}
	}

	return best ? best->cpu : -1;
}

static int cass_select_task_rq_fair(struct task_struct *p, int prev_cpu,
				    int sd_flag, int wake_flags)
{
	bool sync = (wake_flags & WF_SYNC) && !(current->flags & PF_EXITING);
	int cpu;

	/* Linux 4.9 passes domain flags separately from wake flags. */
	if (sd_flag & SD_BALANCE_EXEC)
		return prev_cpu;
	if (!(sd_flag & SD_BALANCE_FORK))
		sync_entity_load_avg(&p->se);

	rcu_read_lock();
	cpu = cass_best_cpu(p, prev_cpu, sync, false,
			    sd_flag & SD_BALANCE_FORK, tsk_cpus_allowed(p));
	rcu_read_unlock();

	/* core.c handles affinity, hotplug and isolated-CPU fallback. */
	return cpu < 0 ? prev_cpu : cpu;
}

int cass_select_task_rq_rt(struct task_struct *p,
			    const struct cpumask *lowest_mask)
{
	int cpu;

	/* cpupri_find() filters RT priorities and non-preemptible CPUs. */
	rcu_read_lock();
	cpu = cass_best_cpu(p, task_cpu(p), false, true, false, lowest_mask);
	rcu_read_unlock();
	return cpu;
}
