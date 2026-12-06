/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_REKERNEL_H
#define _LINUX_REKERNEL_H

#include <linux/cgroup.h>
#include <linux/compiler.h>
#include <linux/freezer.h>
#include <linux/sched.h>
#include <linux/sched/jobctl.h>
#include <uapi/linux/android/binder.h>

static inline bool rekernel_task_frozen(struct task_struct *task)
{
	struct task_struct *leader;

	if (!task)
		return false;

	leader = task->group_leader;
	return (READ_ONCE(leader->jobctl) & JOBCTL_TRAP_FREEZE) ||
	       (READ_ONCE(leader->flags) & PF_FROZEN) ||
	       cgroup_freezing(leader);
}

void rekernel_binder_transaction(bool reply, struct task_struct *src,
				 struct task_struct *dst, bool oneway,
				 struct binder_transaction_data *tr);
void rekernel_binder_async_pressure(struct task_struct *src,
				    struct task_struct *dst);
void rekernel_signal(struct task_struct *src, struct task_struct *dst,
		     int sig);

#endif /* _LINUX_REKERNEL_H */
