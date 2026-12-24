// SPDX-License-Identifier: GPL-2.0
/*
 * Placement for the flow scheduler: which CPU a task runs on.
 *
 * The kernel's idle CPU picker already walks the topology in the order
 * flow wants: the previous CPU if its core is fully idle, a fully idle
 * core in the same LLC, then in the same node, then anywhere, and only
 * then partially idle cores. Flow adds a few steps in front of it.
 *
 * When the CPUs differ in capacity, tasks that are more latency critical
 * than most try the fastest CPUs first and tasks that compute for long
 * try the slowest first, see flow_pick_by_capacity(). The picker knows
 * nothing about capacities, and on its own it would keep a task on the
 * kind of core it last ran on.
 *
 * When there are several LLCs and the CPUs do not differ in capacity, a task
 * that is more latency critical than most has a home, see flow_has_home():
 * the largest LLC if they differ in size, or else the LLC it last ran in. It
 * takes an idle CPU there, then the CPU of a clearly less latency critical
 * task there, see flow_take_over(), and only then an idle CPU elsewhere, so
 * that it keeps its working set in one cache. The last resort is the CPU of
 * such a task elsewhere. Without it, hogs away from the homes would keep
 * their CPUs while tasks that are more latency critical wait.
 *
 * For the other tasks, when the LLCs are split into smaller core groups, a
 * fully idle core in the group of the previous CPU is tried first.
 *
 * A wakeup that wins a CPU goes straight to its local DSQ, and the kernel
 * then skips ops.enqueue() for that wakeup, unless the CPU cannot run the
 * task at once, when it hands it back to ops.enqueue(), see SCX_ENQ_IMMED.
 * With --helicoprion, the partner of a waker with tiny bursts tries to take
 * over the CPU of the waker first, see flow_sync_handoff(), and then the idle
 * hardware thread next to it.
 *
 * A task that is queued is not moved to a CPU here, except a hog that
 * moves between kinds of core, see flow_hog_move(): it leaves one of the
 * fastest CPUs for an idle slower one when the fast cores fill up, or goes
 * from a slower CPU to an idle fast core that the statistics timer found, see
 * flow_pull_hog(). For the others, flow_kick_idle() may use the same picker
 * to wake up an idle CPU.
 *
 * Copyright (c) 2026 Galih Tama <galpt@v.recipes>
 */
#ifndef __FLOW_PLACEMENT_BPF_H
#define __FLOW_PLACEMENT_BPF_H

#include "maps.bpf.h"
#include "fair.bpf.h"
#include "slice.bpf.h"

/*
 * Where the preempt count keeps the hard interrupt and NMI counts. Kernel 7.3
 * moved them to the top byte, which the helpers for the older layout do not
 * read. The highest bit is left out, as some architectures keep the request
 * to reschedule there.
 */
enum flow_hardirq_masks {
	FLOW_HARDIRQ_MASK_OLD		= 0x00ff0000,
	FLOW_HARDIRQ_MASK		= 0x7f000000,
};

/*
 * The interrupt that the current wakeup comes from, as a task flag, or zero
 * when the running task wakes up the other one itself.
 */
static __always_inline u32 flow_irq_wakeup(void)
{
	u32 hard = LINUX_KERNEL_VERSION >= KERNEL_VERSION(7, 3, 0) ? FLOW_HARDIRQ_MASK :
								     FLOW_HARDIRQ_MASK_OLD;

	if (get_preempt_count() & hard)
		return FLOW_FLAG_HARDIRQ_WAKEUP;
	if (bpf_in_serving_softirq())
		return FLOW_FLAG_SOFTIRQ_WAKEUP;
	return 0;
}

static __always_inline void flow_tag_wakeup(struct flow_task_ctx *t, u64 wake_flags)
{
	u32 flags = t->flags & ~(FLOW_FLAG_SYNC_WAKEUP | FLOW_FLAG_HARDIRQ_WAKEUP |
				 FLOW_FLAG_SOFTIRQ_WAKEUP | FLOW_FLAG_GRANTED);

	if (wake_flags & SCX_WAKE_SYNC)
		flags |= FLOW_FLAG_SYNC_WAKEUP;
	t->flags = flags | flow_irq_wakeup();
}

/*
 * Some CPU of @mask is idle, or with @smt, has an idle core, which means
 * that all its hardware threads are.
 */
static __always_inline bool flow_idle_intersects(struct bpf_cpumask *mask, bool smt)
{
	const struct cpumask *idle = smt ? scx_bpf_get_idle_smtmask() : scx_bpf_get_idle_cpumask();
	bool found;

	found = bpf_cpumask_intersects(cast_mask(mask), idle);
	scx_bpf_put_idle_cpumask(idle);
	return found;
}

/* With flow_hybrid: a whole core of the fastest kind is idle. */
static bool flow_fast_core_idle(void)
{
	return flow_idle_intersects(&flow_cap_cpumask[FLOW_CAP_TOP], true);
}

/*
 * Claim an idle CPU for @p among the fastest kind of core if @fast is set,
 * or else among the slowest. The fastest need a whole idle core. When there
 * are more than two kinds of core and none of that kind has one, the CPUs
 * above the slowest kind are tried in the first case, and those below the
 * fastest kind in the second. Returns a negative value if there is none.
 */
static s32 flow_pick_in_caps(struct task_struct *p, s32 prev_cpu, u64 wake_flags, bool fast)
{
	u32 first = fast ? FLOW_CAP_TOP : FLOW_CAP_LOW;
	u32 second = fast ? FLOW_CAP_ABOVE_LOW : FLOW_CAP_BELOW_TOP;
	u64 flags = fast ? SCX_PICK_IDLE_CORE : 0;
	struct bpf_cpumask *mask = flow_cap_mask(first);
	s32 cpu;

	if (!mask)
		return -EBUSY;
	cpu = scx_bpf_select_cpu_and(p, prev_cpu, wake_flags, cast_mask(mask), flags);
	if (cpu >= 0 || !flow_cap_mid)
		return cpu;
	mask = flow_cap_mask(second);
	if (!mask)
		return -EBUSY;
	return scx_bpf_select_cpu_and(p, prev_cpu, wake_flags, cast_mask(mask), flags);
}

/* @t runs in short bursts and sleeps often. */
static __always_inline bool flow_short_sleeper(const struct flow_task_ctx *t)
{
	return flow_ewma_burst_avg(&t->ewma) < FLOW_SLEEPER_BURST_NS &&
	       flow_ewma_wait_hz(&t->ewma) >= FLOW_SLEEPER_WAIT_HZ;
}

/*
 * Claim an idle CPU of the capacity that suits @p, when the CPUs differ in
 * capacity. A task that is more latency critical than most, or one that
 * runs in short bursts and sleeps often, takes a fully idle core among the
 * fastest CPUs, and failing that, if there are more than two kinds of
 * core, one anywhere but among the slowest. Its bursts then end soonest,
 * and on the faster cores it leaves its SMT sibling alone. The latency
 * criticality alone would leave out half of a group of tasks that behave
 * alike, such as the threads of a game that wake up for every frame, as
 * each of them is measured against the average of all.
 *
 * A task whose bursts outlast a boosted slice, which counts as a hog, see
 * flow_computes_long(), takes an idle CPU among the slowest and then anywhere
 * but among the fastest, so that it leaves the fastest CPUs to the tasks that
 * wake up. It only does so while no whole core of the fastest kind is
 * idle: on a machine with little else to do, it may as well compute on a
 * fast core, and it moves to a slower one once the fast cores fill up,
 * see flow_hog_leaves(). A hog that ends up on a slower core all the same is
 * moved up later, see flow_pull_hog().
 *
 * Returns a negative value when there is no such CPU or @p is neither
 * kind of task. The caller then looks at every idle CPU, so that no CPU
 * idles while a task waits.
 */
static s32 flow_pick_by_capacity(struct task_struct *p, const struct flow_task_ctx *t,
				 s32 prev_cpu, u64 wake_flags)
{
	if (flow_computes_long(t)) {
		if (flow_fast_core_idle())
			return -EBUSY;
		return flow_pick_in_caps(p, prev_cpu, wake_flags, false);
	}
	if (flow_short_sleeper(t) || flow_is_critical(t))
		return flow_pick_in_caps(p, prev_cpu, wake_flags, true);
	return -EBUSY;
}

/*
 * With flow_hybrid: a hog that has computed for @acc since it woke up and
 * ran out its slice on @cpu, one of the fastest CPUs, gives that CPU up
 * for an idle slower one, as no whole core of the fastest kind is idle
 * for the tasks that wake up. It is charged for the work it gets done
 * there, so it loses no ground for computing more slowly. A hog only moves
 * back up once two whole fast cores are idle, and no hog does so for a while
 * after one gave up a fast core, see flow_pull_hog(), so hogs do not move
 * back and forth while the fast cores are in use.
 */
static bool flow_hog_leaves(u64 acc, s32 cpu)
{
	if (acc < FLOW_SLICE_BOOST_MAX_NS || !flow_cpu_valid(cpu) ||
	    flow_capacity(cpu) != SCX_CPUPERF_ONE || flow_fast_core_idle())
		return false;
	if (!flow_idle_intersects(&flow_cap_cpumask[FLOW_CAP_BELOW_TOP], false))
		return false;
	WRITE_ONCE(flow_fast_left_clk, flow_now());
	return true;
}

/*
 * With flow_hybrid: the task that runs on @cpu, and ran for @acc since it
 * woke up, should move to another kind of core.
 */
static __always_inline bool flow_hog_moves(u64 acc, s32 cpu)
{
	return flow_cs_pulled(flow_cpu_state(cpu)) || flow_hog_leaves(acc, cpu);
}

/*
 * The CPUs where @t, which last ran on @cpu, looks for one. For a latency
 * critical task these are the fastest ones when the CPUs differ in capacity,
 * or those of the largest LLC when the LLCs differ in size. In all other
 * cases they are those of the LLC of @cpu.
 */
static __always_inline struct bpf_cpumask *flow_home_mask(const struct flow_task_ctx *t, s32 cpu)
{
	if (!flow_is_critical(t))
		return flow_llc_mask(flow_llc_of(cpu));
	if (flow_hybrid)
		return flow_cap_mask(FLOW_CAP_TOP);
	if (flow_has_big_cache)
		return &flow_big_cache_cpumask;
	return flow_llc_mask(flow_llc_of(cpu));
}

/*
 * @t is latency critical and there are other LLCs that it had better not
 * move to, as it would find none of its data there, see flow_home_mask().
 */
static __always_inline bool flow_has_home(const struct flow_task_ctx *t)
{
	return flow_nr_llcs > 1 && !flow_hybrid && flow_is_critical(t);
}

/* Claim an idle CPU of any LLC for @p, a negative value if there is none. */
static __always_inline s32 flow_pick_anywhere(struct task_struct *p, s32 prev_cpu, u64 wake_flags)
{
	return scx_bpf_select_cpu_and(p, prev_cpu, wake_flags, p->cpus_ptr, 0);
}

/*
 * Claim an idle CPU for @p, or return a negative value if there is none. A
 * task that has a home only gets one there, see flow_has_home().
 */
static s32 flow_pick_idle_cpu(struct task_struct *p, const struct flow_task_ctx *t,
			      s32 prev_cpu, u64 wake_flags)
{
	s32 cpu;

	if (flow_hybrid) {
		cpu = flow_pick_by_capacity(p, t, prev_cpu, wake_flags);
		if (cpu >= 0)
			return cpu;
	}
	if (flow_has_home(t) && flow_cpu_valid(prev_cpu)) {
		struct bpf_cpumask *home = flow_home_mask(t, prev_cpu);

		return home ? scx_bpf_select_cpu_and(p, prev_cpu, wake_flags,
						     cast_mask(home), 0) : -EBUSY;
	}
	if (flow_nr_groups > flow_nr_llcs && flow_cpu_valid(prev_cpu)) {
		struct bpf_cpumask *group;

		group = flow_group_mask(flow_cpu_group[prev_cpu]);
		if (group) {
			cpu = scx_bpf_select_cpu_and(p, prev_cpu, wake_flags,
						     cast_mask(group), SCX_PICK_IDLE_CORE);
			if (cpu >= 0)
				return cpu;
		}
	}
	return flow_pick_anywhere(p, prev_cpu, wake_flags);
}

/*
 * The other hardware thread of @cpu is busy at @now while a whole core is
 * idle, so a task running on @cpu would be faster on that core. The
 * sibling only counts when it did not go idle during the whole last period
 * or when its CPU is being handed back and forth as well. A task that
 * occupies the sibling for a moment does not count, or every short task
 * that runs next to a hand-off would move it.
 */
static __always_inline bool flow_smt_contended(s32 cpu, u64 now)
{
	const struct cpumask *idle;
	u32 sib = flow_cpu_sibling[cpu];
	struct flow_cpu_state *cs;
	bool contended = false;

	if (sib == cpu || sib >= FLOW_MAX_CPUS)
		return false;
	cs = flow_cpu_state(sib);
	if (flow_cs_idle_start(cs) ||
	    (!flow_cs_busy(cs) && now - flow_cs_handoff(cs) > FLOW_SLICE_MIN_NS))
		return false;

	idle = scx_bpf_get_idle_cpumask();
	if (!bpf_cpumask_test_cpu(sib, idle)) {
		const struct cpumask *idle_smt = scx_bpf_get_idle_smtmask();

		contended = !bpf_cpumask_empty(idle_smt);
		scx_bpf_put_idle_cpumask(idle_smt);
	}
	scx_bpf_put_idle_cpumask(idle);
	return contended;
}

/*
 * A waker that keeps going to sleep right after it wakes up a related task,
 * as the two sides of a request and its reply do, is about to leave its
 * CPU, so the wakee takes that CPU over. It skips the IPI and the idle
 * exit of another CPU and finds what the waker just wrote still in the
 * cache. Only the partner of the waker qualifies, see flow_select_cpu(),
 * so a waker that wakes up a whole group of tasks does not pile them up on
 * its own CPU. Only tasks with tiny bursts take part. Threads that hand
 * frames or work items to each other run far longer, and moving them onto
 * one CPU makes them wait for each other. While a whole core is idle, a
 * CPU whose other hardware thread is kept busy is not handed over: the
 * wakee goes to the idle core and its waker follows it there at the next
 * hand-off.
 *
 * While some CPU still goes idle, the waker goes to sleep on its own and
 * its slice is trimmed, so that a wrong guess delays the wakee by
 * FLOW_SYNC_SLICE_NS at most. Once no CPU was idle at any time in a period
 * while tasks waited, every sleep and wakeup costs more because the CPUs
 * are shared, and a waker that does not sleep after all would wait for a
 * CPU anyway. The wakee then preempts the waker, which goes back to the
 * local DSQ and finds the reply when it resumes, instead of sleeping and
 * being woken up for it. Both get FLOW_SYNC_SLICE_NS, so neither holds the
 * CPU for long if the guess was wrong.
 *
 * Tasks already in the local DSQ of the CPU or in its own DSQ, or a task of
 * the LLC that is due a maximum slice before the wakee and has already
 * waited for a tick, are not skipped. The wakee then waits in the DSQ of
 * the CPU, where ops.dispatch() weighs it against them as it does for
 * pinned tasks. If it went to the local DSQ while the DSQ of the CPU holds
 * tasks, hand-offs that go back and forth could keep ops.dispatch() from
 * ever running, and those tasks would wait. A task that has just woken up
 * is left to the tick of a busy CPU, as it would be without hand-offs,
 * rather than delaying the hand-off.
 */
static bool flow_sync_handoff(struct task_struct *p, struct flow_task_ctx *t,
			      struct task_struct *waker, struct flow_task_ctx *wt, u64 now)
{
	s32 cpu = bpf_get_smp_processor_id();
	struct task_struct *head = NULL;
	u64 deadline;
	s32 queued;
	u32 llc;

	if (wt->sync_score < FLOW_SYNC_SCORE_MIN ||
	    flow_ewma_burst_avg(&t->ewma) >= FLOW_SYNC_WAKE_NS ||
	    flow_ewma_burst_avg(&wt->ewma) >= FLOW_SYNC_WAKE_NS ||
	    flow_has_flag(t, FLOW_FLAG_HARDIRQ_WAKEUP | FLOW_FLAG_SOFTIRQ_WAKEUP) ||
	    !flow_cpu_valid(cpu) || !flow_may_run_on(p, cpu))
		return false;

	queued = scx_bpf_dsq_nr_queued(SCX_DSQ_LOCAL);

	/*
	 * The queue length is sampled, so only look at the DSQ when it was in
	 * use.
	 */
	llc = flow_llc_of(cpu);
	if (flow_llc_queued(llc))
		head = __COMPAT_scx_bpf_dsq_peek(flow_llc_dsq(llc));
	else if (flow_smt_contended(cpu, now))
		return false;

	deadline = flow_handoff_deadline(p, t, now);
	flow_cs_set_handoff(flow_cpu_state(cpu), now);

	if (queued || flow_cpu_dsq_busy(cpu) ||
	    (head && time_before(head->scx.dsq_vtime, deadline - FLOW_SLICE_MAX_NS) &&
	     time_after(bpf_jiffies64(), head->scx.runnable_at + 1) &&
	     bpf_cpumask_test_cpu(cpu, head->cpus_ptr))) {
		scx_bpf_dsq_insert_vtime(p, flow_cpu_dsq(cpu), FLOW_SYNC_SLICE_NS, deadline, 0);
	} else if (head && flow_saturated()) {
		flow_set_flag(wt, FLOW_FLAG_YIELDED);
		scx_bpf_task_set_dsq_vtime(p, deadline);
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, FLOW_SYNC_SLICE_NS, SCX_ENQ_PREEMPT);
		return true;
	} else {
		flow_insert_local(p, FLOW_SYNC_SLICE_NS, deadline, 0);
	}
	flow_cut_slice(waker, cpu, flow_cpu_state(cpu), FLOW_SYNC_SLICE_NS);
	return true;
}

/*
 * When @p, the partner of @waker, cannot take over the CPU of the waker, it
 * can still run on the other hardware thread of that core if it is idle.
 * The two share the L1 and L2 caches of the core, so what the waker wrote is
 * close to the wakee, and a tiny wakee slows the core of its waker only for
 * a moment. Returns the CPU claimed for @p, or a negative value if there is
 * none.
 */
static s32 flow_claim_sibling(const struct task_struct *p, const struct flow_task_ctx *t,
			      const struct flow_task_ctx *wt)
{
	s32 cpu = bpf_get_smp_processor_id();
	u32 sib;

	if (!flow_cpu_valid(cpu) || flow_ewma_burst_avg(&t->ewma) >= FLOW_SYNC_WAKE_NS ||
	    flow_ewma_burst_avg(&wt->ewma) >= FLOW_SYNC_WAKE_NS)
		return -EBUSY;

	sib = flow_cpu_sibling[cpu];
	if (sib == cpu || sib >= FLOW_MAX_CPUS || !flow_may_run_on(p, sib) ||
	    !scx_bpf_test_and_clear_cpu_idle(sib))
		return -EBUSY;
	return sib;
}

/*
 * Score whether @t, which is waking up, went to sleep soon after it woke up
 * another task, as the two sides of a request and its reply do. Its burst
 * is all that it ran between its last wakeup and that sleep. A short burst
 * that woke up nobody says nothing either way: the partner of @t may have
 * been preempted by @t itself, see flow_sync_handoff(), so it was not
 * asleep when @t replied.
 */
static __always_inline void flow_learn_sync(struct flow_task_ctx *t)
{
	if (flow_acc(t) >= FLOW_SYNC_WAKE_NS)
		t->sync_score >>= 1;
	else if (flow_has_flag(t, FLOW_FLAG_WOKE))
		t->sync_score = flow_min(t->sync_score + FLOW_SYNC_SCORE_STEP, FLOW_SYNC_SCORE_MAX);
	flow_clear_flag(t, FLOW_FLAG_WOKE | FLOW_FLAG_YIELDED);
}

/* @t is no longer taken to sleep soon after it wakes up a partner. */
static __always_inline void flow_drop_sync(struct flow_task_ctx *t)
{
	t->sync_score = 0;
}

/* What @t learned about its partner no longer holds. */
static __always_inline void flow_forget_partner(struct flow_task_ctx *t)
{
	flow_drop_sync(t);
	t->last_waker = 0;
}

/*
 * With --helicoprion, ops.runnable(), ops.stopping() and ops.quiescent()
 * are not registered. Every callback adds a fixed cost to each switch, and
 * tasks that hand a CPU back and forth switch hundreds of thousands of
 * times a second, so leaving these three out shortens such a round trip by
 * about a tenth. Their work is done here instead, when @waker wakes up @p
 * at @now: the CPU time that @p used since it was last charged is charged,
 * the burst that its sleep ended is folded in and the two tasks are
 * linked. @wt is NULL when @waker has no context, as the idle task does, or
 * when the wakeup comes from an interrupt.
 */
static __always_inline void flow_wake_task(struct task_struct *p, struct flow_task_ctx *t,
					   struct task_struct *waker, struct flow_task_ctx *wt,
					   u64 now)
{
	flow_charge_exec(p, t);
	flow_learn_sync(t);
	flow_end_burst(t, now);
	flow_restart_burst(t);
	if (!wt)
		return;
	flow_note_wakeup(t, wt, now);
	flow_set_flag(wt, FLOW_FLAG_WOKE);
	t->last_waker = waker->pid;
}

/*
 * The task running here, which wakes up another one when called from a
 * wakeup, and its context. The context is NULL for a task without one, such
 * as the idle task, and for a wakeup from an interrupt, which the running
 * task has no part in.
 */
static __always_inline struct flow_task_ctx *flow_waker_ctx(struct task_struct **waker)
{
	*waker = bpf_get_current_task_btf();
	if (flow_irq_wakeup())
		return NULL;
	return flow_task_ctx(*waker);
}

/*
 * The work that --helicoprion adds to the wakeup of @p, in one place. The
 * callbacks that it leaves out are done here, see flow_wake_task(), and @p
 * may take over the CPU of its waker, which returns true with that CPU in
 * @cpu, or claim the hardware thread next to it, which only sets @cpu.
 */
static __always_inline bool flow_mode_wakeup(struct task_struct *p, struct flow_task_ctx *t,
					     u64 wake_flags, s32 *cpu)
{
	if (flow_helicoprion && (wake_flags & SCX_WAKE_TTWU)) {
		struct task_struct *waker;
		struct flow_task_ctx *wt = flow_waker_ctx(&waker);
		u64 now = flow_now();
		bool related;

		/*
		 * Only the task that last woke up the waker, and was last woken
		 * up by it in turn, takes over the CPU of the waker. Threads
		 * released by the same task, or passing work along a chain,
		 * keep running on CPUs of their own. A realtime waker, or one
		 * boosted to a realtime priority, keeps its CPU, so the wakee
		 * would only wait behind it.
		 */
		related = wt && wt->last_waker == p->pid && t->last_waker == waker->pid &&
			  waker->prio >= FLOW_MAX_RT_PRIO;

		flow_wake_task(p, t, waker, wt, now);
		if (related) {
			if (flow_sync_handoff(p, t, waker, wt, now)) {
				*cpu = bpf_get_smp_processor_id();
				return true;
			}
			*cpu = flow_claim_sibling(p, t, wt);
		}
	}
	return false;
}

/*
 * Claim a whole idle core among the fastest CPUs for @p, a hog, as long as
 * another whole core of them is left idle for the tasks that wake up.
 * Returns a negative value if there is none, and wakes the CPU that was
 * claimed, which puts it back among the idle ones.
 */
static s32 flow_claim_spare_fast_core(struct task_struct *p, s32 prev_cpu, u64 wake_flags)
{
	struct bpf_cpumask *mask = flow_cap_mask(FLOW_CAP_TOP);
	s32 cpu;

	if (!mask)
		return -EBUSY;
	cpu = scx_bpf_select_cpu_and(p, prev_cpu, wake_flags, cast_mask(mask),
				     SCX_PICK_IDLE_CORE);
	if (cpu < 0 || flow_fast_core_idle())
		return cpu;
	scx_bpf_kick_cpu(cpu, SCX_KICK_IDLE);
	return -EBUSY;
}

/*
 * With flow_hybrid: @p, due at @deadline with @slice, is the last runnable
 * task of @cpu and a hog that moves to another kind of core, see
 * flow_hog_moves(). It goes straight to a spare idle core among the fastest
 * when it was pulled up, or else to an idle CPU among the slowest, or failing
 * that anywhere but among the fastest. Returns false if there was none to
 * claim after all.
 */
static __noinline bool flow_hog_move(struct task_struct *p, const struct flow_task_ctx *t,
				     s32 cpu, u64 deadline, u64 slice)
{
	s32 target;

	if (!flow_cpu_valid(cpu))
		return false;
	if (flow_cs_pulled(flow_cpu_state(cpu)))
		target = flow_claim_spare_fast_core(p, cpu, 0);
	else if (flow_hog_leaves(flow_acc(t), cpu))
		target = flow_pick_in_caps(p, cpu, 0, false);
	else
		return false;
	if (target < 0)
		return false;
	scx_bpf_task_set_dsq_vtime(p, deadline);
	scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | target, slice, 0);
	return true;
}

/* What the statistics timer saw of the CPUs, for flow_pull_hog(). */
struct flow_pull {
	u32	idle_cores;		/* idle whole fast cores */
	u32	long_idle;		/* one has been idle for long */
	s32	hog_cpu;		/* a slower CPU that runs a hog */
};

struct flow_pull flow_pull = { .hog_cpu = -1 };

/* @cs has been idle since FLOW_PULL_IDLE_NS before @now or earlier. */
static __always_inline bool flow_idle_long(struct flow_cpu_state *cs, u64 now)
{
	u64 start = flow_cs_idle_start(cs);

	return start && time_after(now, start + FLOW_PULL_IDLE_NS);
}

/*
 * The task of @cpu may be moved to one of the fastest CPUs: it runs as a hog,
 * is not latency critical and may run there.
 */
static __always_inline bool flow_pullable(s32 cpu, u64 now)
{
	struct flow_cpu_state *cs = flow_cpu_state(cpu);
	struct bpf_cpumask *top = flow_cap_mask(FLOW_CAP_TOP);
	struct task_struct *curr;
	bool fits = false;

	if (!top || now - flow_cs_burst_start(cs) < FLOW_SLICE_BOOST_MAX_NS ||
	    flow_cs_lat_cri(cs) >= flow_urgent_bar())
		return false;
	bpf_rcu_read_lock();
	curr = __COMPAT_scx_bpf_cpu_curr(cpu);
	if (curr && curr->pid && !flow_is_pinned(curr))
		fits = bpf_cpumask_intersects(cast_mask(top), curr->cpus_ptr);
	bpf_rcu_read_unlock();
	return fits;
}

/*
 * With flow_hybrid: take note of @cpu for flow_pull_hog(). @idle says whether
 * the CPU is idle. A CPU that has not run anything since the scheduler was
 * loaded starts to count as idle here.
 */
static __always_inline void flow_pull_sample(s32 cpu, struct flow_cpu_state *cs, bool idle,
					     u64 now)
{
	const struct cpumask *idle_smt;
	u32 sib;

	if (!flow_cpu_valid(cpu))
		return;
	if (idle && !flow_cs_idle_start(cs))
		flow_cs_go_idle(cs);
	if (flow_capacity(cpu) != SCX_CPUPERF_ONE) {
		if (!idle && flow_pull.hog_cpu < 0 && flow_pullable(cpu, now))
			flow_pull.hog_cpu = cpu;
		return;
	}

	sib = flow_cpu_sibling[cpu];
	/* Count each core once, at its first CPU. */
	if (sib < (u32)cpu || sib >= FLOW_MAX_CPUS)
		return;
	idle_smt = scx_bpf_get_idle_smtmask();
	if (bpf_cpumask_test_cpu(cpu, idle_smt)) {
		flow_pull.idle_cores++;
		if (flow_idle_long(cs, now) && flow_idle_long(flow_cpu_state(sib), now))
			flow_pull.long_idle = 1;
	}
	scx_bpf_put_idle_cpumask(idle_smt);
}

/*
 * With flow_hybrid, once the timer has looked at every CPU: when a hog runs on
 * a slower CPU while two whole cores of the fastest kind are idle, one of them
 * for a while, interrupt the hog so that it moves up, see flow_keep_prev().
 * One core is left for the tasks that wake up. At most one hog is moved per
 * period, and none for FLOW_PULL_HOLD_NS after a hog gave up a fast core.
 */
static void flow_pull_hog(u64 now)
{
	u64 left = READ_ONCE(flow_fast_left_clk);
	s32 cpu = flow_pull.hog_cpu;

	if (flow_pull.idle_cores >= 2 && flow_pull.long_idle && flow_cpu_valid(cpu) &&
	    (!left || time_after(now, left + FLOW_PULL_HOLD_NS))) {
		flow_cs_set_pull(flow_cpu_state(cpu), true);
		scx_bpf_kick_cpu(cpu, SCX_KICK_PREEMPT);
		flow_stat_inc(FLOW_STAT_KICK_PREEMPT);
	}
	flow_pull.idle_cores = 0;
	flow_pull.long_idle = 0;
	flow_pull.hog_cpu = -1;
}

#endif /* __FLOW_PLACEMENT_BPF_H */
