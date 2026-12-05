/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Landlock - mutable domains and supervisor support
 *
 * Copyright © 2026 Tingmao Wang <m@maowtm.org>
 */

#ifndef _SECURITY_LANDLOCK_SUPERVISOR_H
#define _SECURITY_LANDLOCK_SUPERVISOR_H

#ifdef CONFIG_SECURITY_LANDLOCK_SUPERVISE

#include <linux/bug.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/slab.h>

#include "ruleset.h"

struct landlock_domain;

/**
 * struct landlock_committed_supervisor_rules - dynamic set of rules,
 *            allowed and quieted permissions committed to a supervisor.
 *
 * This is effectively a stripped down struct landlock_ruleset, without the
 * (unneeded by supervisor) lock, id and handled accesses.
 */
struct landlock_committed_supervisor_rules {
	/**
	 * @usage: Reference count for this structure to keep it alive outside
	 * of RCU.
	 */
	refcount_t usage;
	/**
	 * @rules: Red-black tree storage for rules.
	 */
	struct landlock_rules rules;
	/**
	 * @allowed_permission: Additional permissions allowed by this layer.
	 */
	struct permission_masks allowed_permission;
	/**
	 * @quiet_permission: Additional permissions quieted by this layer.
	 */
	struct permission_masks quiet_permission;
};

/**
 * create_committed_supervisor_rules - Allocate and initialize an empty
 *                                     committed rules structure.
 */
static inline struct landlock_committed_supervisor_rules *
create_committed_supervisor_rules(void)
{
	struct landlock_committed_supervisor_rules *rules;

	rules = kzalloc(sizeof(*rules), GFP_KERNEL_ACCOUNT);
	if (!rules)
		return NULL;
	rules->rules.root_inode = RB_ROOT;

#if IS_ENABLED(CONFIG_INET)
	rules->rules.root_net_port = RB_ROOT;
#endif /* IS_ENABLED(CONFIG_INET) */

	refcount_set(&rules->usage, 1);
	return rules;
}

/**
 * put_committed_supervisor_rules - Release a reference to committed rules
 *                                  without synchronizing RCU.
 *
 * @rules: Snapshot to release, or NULL.  The caller must be able to sleep.
 */
static inline void put_committed_supervisor_rules(
	struct landlock_committed_supervisor_rules *rules)
{
	if (!rules)
		return;

	might_sleep();
	if (refcount_dec_and_test(&rules->usage)) {
		landlock_free_rules(&rules->rules);
		kfree(rules);
	}
}

/**
 * struct landlock_supervisor - Shared state between a supervisor ruleset
 *                              and a supervisee ruleset or domain.
 */
struct landlock_supervisor {
	/**
	 * @usage: Reference count for this structure.
	 */
	refcount_t usage;
	/**
	 * @committed_rules: A RCU-protected container of "live" rules for this
	 * supervisor.  On update, a new copy is created and this pointer is
	 * swapped, with the old struct freed after an RCU grace period.
	 *
	 * This field may be NULL if no rules have been committed yet.
	 */
	struct landlock_committed_supervisor_rules __rcu *committed_rules;
};

struct landlock_supervisor *landlock_create_supervisor(void);

static inline void
landlock_get_supervisor(struct landlock_supervisor *supervisor)
{
	if (WARN_ON_ONCE(!supervisor))
		return;

	refcount_inc(&supervisor->usage);
}

void landlock_put_supervisor(struct landlock_supervisor *supervisor);

int landlock_commit_supervisor(struct landlock_ruleset *ruleset);

/**
 * landlock_get_supervisor_committed_rules_rcu - Get committed rules
 *            from a landlock_supervisor struct assuming caller holds a RCU
 *            read lock.
 *
 * @supervisor: The supervisor to get the committed ruleset from, can be
 *              NULL.
 *
 * Returns: The committed ruleset, or NULL if no rules has been committed
 *          yet or @supervisor is NULL.
 */
static inline struct landlock_committed_supervisor_rules *
landlock_get_supervisor_committed_rules_rcu(
	struct landlock_supervisor *supervisor)
{
	if (!supervisor)
		return NULL;

	RCU_LOCKDEP_WARN(
		!rcu_read_lock_held(),
		"landlock_get_supervisor_committed_rules_rcu() requires RCU");
	return rcu_dereference(supervisor->committed_rules);
}

/**
 * struct supervisor_committed_cache - Snapshot of committed rules for each
 *                                     layer.
 *
 * This structure holds references to committed rules for each supervised
 * layer, and can be used across a sleeping pathwalk, even if a supervisor
 * commits in the middle.
 */
struct supervisor_committed_cache {
	/**
	 * @rules: Snapshot for each domain layer, or NULL when there is none.
	 */
	struct landlock_committed_supervisor_rules *rules[LANDLOCK_MAX_NUM_LAYERS];
};

void landlock_capture_supervisor_committed_cache(
	const struct landlock_domain *const domain,
	struct supervisor_committed_cache *cache);

void landlock_release_supervisor_committed_cache(
	struct supervisor_committed_cache *cache);

bool landlock_unmask_supervisor_layers(
	const struct landlock_domain *const domain,
	const struct landlock_id id,
	struct layer_masks *const masks,
	const struct supervisor_committed_cache *cache);

#else
/*
 * Make this an opaque struct so that even if
 * !CONFIG_SECURITY_LANDLOCK_SUPERVISE, a pointer variable of this type can
 * be declared
 */
struct supervisor_committed_cache;
#endif /* CONFIG_SECURITY_LANDLOCK_SUPERVISE */

#endif /* _SECURITY_LANDLOCK_SUPERVISOR_H */
