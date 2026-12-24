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
 * usual. A thread that was sent to an idle CPU which could not run it at
 * once is handed back by the kernel and counts as woken up again, see
 * flow_is_wakeup().
 *
 * A realtime task can take the CPU just as a thread is sent there. The
 * thread is then handed back and queued, without a second grant, unless it
 * is bound to that CPU: it keeps its grant and runs right after the realtime
 * task. In a queue it would wait for the task that ran there before, which
 * can take many milliseconds when that one is bound as well.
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
 * What was granted for an earlier run of @t does not carry over, so forget
 * it. Returns true if this enqueue hands that grant back before the thread
 * got to run, see flow_kthread_grant().
 */
static __always_inline bool flow_take_grant_back(struct flow_task_ctx *t, u64 enq_flags)
{
	return flow_take_flag(t, FLOW_FLAG_GRANTED) && (enq_flags & SCX_ENQ_REENQ);
}

/* Let @p of @t run on @cpu next, on a grant, due at @deadline. */
static __always_inline void flow_insert_grant(struct task_struct *p, struct flow_task_ctx *t,
					      s32 cpu, u64 deadline, u64 flags)
{
	flow_set_flag(t, FLOW_FLAG_GRANTED);
	scx_bpf_task_set_dsq_vtime(p, deadline);
	scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | cpu, FLOW_KTHREAD_SLICE_NS,
			   SCX_ENQ_PREEMPT | flags);
	flow_stat_inc(FLOW_STAT_KICK_PREEMPT);
}

/*
 * Take a grant on @cpu for a kernel thread bound to it. The thread has no
 * other CPU to go to, so it does not matter when the task there stops, and
 * a grant that was @handed_back still holds, as it is paid for. The CPU stops
 * being a victim, so that no wakeup takes it over before the thread ran. An
 * idle CPU needs no grant and is woken up as usual.
 */
static __always_inline bool flow_grant_bound(s32 cpu, bool handed_back)
{
	struct flow_cpu_state *cs = flow_cpu_state(cpu);

	if (flow_cs_idle_start(cs) || flow_cs_lat_cri(cs) >= flow_urgent_bar())
		return false;
	if (!handed_back && !flow_cs_take_grant(cs, flow_now()))
		return false;
	flow_cs_clear_victim(cs);
	return true;
}

/*
 * Put @p, a kernel thread that was just woken up, on the CPU of a task that
 * is not latency critical, due at @deadline, if it runs in short bursts and
 * the budget of that CPU allows it. When a realtime task takes that CPU at
 * the same time, a thread that is not bound is handed back, see
 * SCX_ENQ_IMMED, and is queued, as another grant would spend the budget over
 * and over. A bound one waits for the realtime task in the local DSQ.
 * Returns false if @p still has to be queued.
 */
static __always_inline bool flow_kthread_grant(struct task_struct *p, struct flow_task_ctx *t,
					       s32 cpu, u32 llc, bool pinned, u64 deadline,
					       u64 enq_flags, bool handed_back)
{
	struct flow_victim v;

	if (!(p->flags & PF_KTHREAD) || (handed_back && !pinned))
		return false;
	if (!handed_back && (!flow_is_wakeup(p, enq_flags) ||
			     flow_ewma_burst_avg(&t->ewma) >= FLOW_KTHREAD_SLICE_NS))
		return false;

	if (pinned) {
		if (!flow_grant_bound(cpu, handed_back))
			return false;
		flow_insert_grant(p, t, cpu, deadline, 0);
		return true;
	}
	if (!flow_pick_victim(p, t, cpu, llc, false, flow_urgent_bar(), &v) ||
	    !flow_cpu_valid(v.cpu) ||
	    !flow_cs_take_grant(flow_cpu_state(v.cpu), flow_now()) || !flow_claim_victim(&v))
		return false;
	flow_insert_grant(p, t, v.cpu, deadline, SCX_ENQ_IMMED);
	return true;
}

#endif /* __FLOW_KTHREAD_BPF_H */
