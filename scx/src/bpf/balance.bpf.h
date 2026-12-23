// SPDX-License-Identifier: GPL-2.0
/*
 * Balance between the LLCs for the flow scheduler.
 *
 * A CPU takes work from another LLC only when its own queues are empty and
 * its previous task does not run on, see flow_keep_prev() and flow_steal().
 * With one task for each CPU of an LLC and nothing waiting, that does not
 * happen until some other task passes through, even while many tasks wait
 * in another LLC. The statistics timer evens this out. It counts the tasks
 * that each LLC runs or holds in its queues and weighs them against the
 * capacity of its CPUs. When one LLC still holds more than another after a
 * task moved over, for FLOW_BALANCE_RUNS runs in a row, one waiting hog is
 * moved to the queue of the other. Only hogs that are not latency critical
 * are moved, so a task that wakes up there is still due before them.
 *
 * Copyright (c) 2026 Galih Tama <galpt@v.recipes>
 */
#ifndef __FLOW_BALANCE_BPF_H
#define __FLOW_BALANCE_BPF_H

#include "maps.bpf.h"
#include "fair.bpf.h"
#include "preempt.bpf.h"

/* What the statistics timer saw of the CPUs of an LLC. */
struct flow_llc_load {
	u64	nr_busy;		/* CPUs that run a task */
	u64	cap;			/* capacity of its CPUs */
};

static struct flow_llc_load flow_llc_load[FLOW_MAX_LLCS];

/* Runs of the timer in a row that found the LLCs out of balance. */
static u32 flow_imbalance_runs;

/* Take note of @cpu, which is @idle or not, for flow_balance_llcs(). */
static __always_inline void flow_balance_sample(s32 cpu, bool idle)
{
	u32 llc;

	if (!flow_cpu_valid(cpu))
		return;
	llc = flow_llc_of(cpu);
	if (llc >= FLOW_MAX_LLCS)
		return;
	flow_llc_load[llc].nr_busy += !idle;
	flow_llc_load[llc].cap += flow_hybrid ? flow_capacity(cpu) : SCX_CPUPERF_ONE;
}

/*
 * Move the first hog of the queue of @src that may run on a CPU of @dst to
 * the queue of @dst, and wake an idle CPU there for it.
 */
static void flow_move_hog_llc(u32 src, u32 dst)
{
	struct bpf_cpumask *mask = flow_llc_mask(dst);
	struct task_struct *p;
	bool moved = false;
	u32 seen = 0;
	s32 cpu;

	if (!mask)
		return;
	/* A timer callback runs outside the RCU section the iterator needs. */
	bpf_rcu_read_lock();
	bpf_for_each(scx_dsq, p, flow_llc_dsq(src), 0) {
		struct flow_task_ctx *t;

		if (seen++ >= FLOW_AHEAD_DEPTH)
			break;
		t = flow_task_ctx(p);
		if (!t || !flow_computes_long(t) || flow_is_urgent(t) || flow_is_pinned(p) ||
		    !bpf_cpumask_intersects(cast_mask(mask), p->cpus_ptr))
			continue;
		moved = scx_bpf_dsq_move_vtime(BPF_FOR_EACH_ITER, p, flow_llc_dsq(dst), 0);
		break;
	}
	bpf_rcu_read_unlock();
	if (!moved)
		return;
	flow_stat_inc(FLOW_STAT_STEAL);
	cpu = scx_bpf_pick_idle_cpu(cast_mask(mask), 0);
	if (cpu >= 0)
		scx_bpf_kick_cpu(cpu, SCX_KICK_IDLE);
}

/*
 * Once the timer has looked at every CPU and counted the queues, find the LLC
 * that holds the most for its capacity among those with waiting tasks, and
 * the one that holds the least. Loads are compared by cross multiplication.
 */
static void flow_balance_llcs(void)
{
	u64 src_load = 0, src_cap = 0, dst_load = 0, dst_cap = 0;
	u32 llc, src = 0, dst = 0;

	bpf_for(llc, 0, flow_nr_llcs) {
		u64 load, cap, queued;

		if (llc >= FLOW_MAX_LLCS)
			break;
		queued = flow_llc_queued(llc);
		load = flow_llc_load[llc].nr_busy + queued;
		cap = flow_llc_load[llc].cap;
		flow_llc_load[llc].nr_busy = 0;
		flow_llc_load[llc].cap = 0;
		if (!cap)
			continue;
		if (queued && (!src_cap || load * src_cap > src_load * cap)) {
			src = llc;
			src_load = load;
			src_cap = cap;
		}
		if (!dst_cap || load * dst_cap < dst_load * cap) {
			dst = llc;
			dst_load = load;
			dst_cap = cap;
		}
	}

	/* The move must not leave @dst holding more than @src. */
	if (!src_cap || !dst_cap || src == dst ||
	    (src_load - 1) * dst_cap < (dst_load + 1) * src_cap) {
		flow_imbalance_runs = 0;
		return;
	}
	if (++flow_imbalance_runs < FLOW_BALANCE_RUNS)
		return;
	flow_imbalance_runs = 0;
	flow_move_hog_llc(src, dst);
}

#endif /* __FLOW_BALANCE_BPF_H */
