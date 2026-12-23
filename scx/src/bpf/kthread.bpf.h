// SPDX-License-Identifier: GPL-2.0
/*
 * Prompt service for the kernel threads of the flow scheduler.
 *
 * Threads such as ksoftirqd and the workqueue workers finish work that user
 * tasks wait for, in runs that are usually very short. A kernel thread with
 * short bursts that is woken up and queued, as it finds no idle CPU, is put
 * straight onto the CPU of a task that is not latency critical: its own CPU
 * when it is bound to one, else a victim as in preempt.bpf.h. It runs there
 * for at most FLOW_KTHREAD_SLICE_NS, and whatever it has left to do is
 * scheduled like the work of any other task. While the task on that CPU is
 * latency critical, or the CPU is out of budget, the thread is queued as
 * usual. So is a wakeup that the kernel hands back, see SCX_ENQ_IMMED.
 *
 * The budget of a CPU bounds how much it can run ahead of its other tasks.
 * It is the time stamp kthread_clk. A grant moves it forward from the later
 * of itself and now by FLOW_KTHREAD_SHARE slices, and no grant is made while
 * it is more than FLOW_KTHREAD_BURST_NS ahead of now. When a CPU makes the
 * last of n grants in a time W, the earlier ones have moved kthread_clk at
 * least n - 1 steps past the start of W, and it is still no more than
 * FLOW_KTHREAD_BURST_NS ahead of now, so n - 1 is at most
 * (W + FLOW_KTHREAD_BURST_NS) divided by the step. The grants then add up to
 * at most
 *
 *	(W + FLOW_KTHREAD_BURST_NS) / FLOW_KTHREAD_SHARE
 *		+ FLOW_KTHREAD_SLICE_NS
 *
 * of CPU time, a tenth of W and half a millisecond.
 *
 * Copyright (c) 2026 Galih Tama <galpt@v.recipes>
 */
#ifndef __FLOW_KTHREAD_BPF_H
#define __FLOW_KTHREAD_BPF_H

#include "maps.bpf.h"
#include "preempt.bpf.h"

/*
 * Put @p, a kernel thread that was just woken up, on the CPU of a task that
 * is not latency critical, due at @deadline, if it runs in short bursts and
 * the budget of that CPU allows it. Returns false if @p still has to be
 * queued.
 */
static __always_inline bool flow_kthread_grant(struct task_struct *p, struct flow_task_ctx *t,
					       s32 cpu, u32 llc, bool pinned, u64 deadline,
					       u64 enq_flags)
{
	struct flow_victim v;

	if (!(p->flags & PF_KTHREAD) || !(enq_flags & SCX_ENQ_WAKEUP) ||
	    flow_ewma_burst_avg(&t->ewma) >= FLOW_KTHREAD_SLICE_NS)
		return false;
	if (!flow_pick_victim(p, t, cpu, llc, pinned, flow_urgent_bar(), &v) ||
	    !flow_cpu_valid(v.cpu) ||
	    !flow_cs_take_grant(flow_cpu_state(v.cpu), flow_now()) || !flow_claim_victim(&v))
		return false;

	flow_set_flag(t, FLOW_FLAG_GRANTED);
	scx_bpf_task_set_dsq_vtime(p, deadline);
	scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | v.cpu, FLOW_KTHREAD_SLICE_NS,
			   SCX_ENQ_PREEMPT | SCX_ENQ_IMMED);
	flow_stat_inc(FLOW_STAT_KICK_PREEMPT);
	return true;
}

#endif /* __FLOW_KTHREAD_BPF_H */
