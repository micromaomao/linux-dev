/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Landlock - mutable domains and supervisor support
 *
 * Copyright © 2026 Tingmao Wang <m@maowtm.org>
 */

#include <linux/err.h>
#include <linux/errno.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/slab.h>

#include "domain.h"
#include "ruleset.h"
#include "supervisor.h"

/**
 * landlock_create_supervisor - Create a new supervisor
 *
 * Creates a new supervisor structure with an empty committed ruleset.
 *
 * Returns: A newly allocated supervisor, or an error pointer.
 */
struct landlock_supervisor *landlock_create_supervisor(void)
{
	struct landlock_supervisor *supervisor;

	supervisor = kzalloc(sizeof(*supervisor), GFP_KERNEL_ACCOUNT);
	if (!supervisor)
		return ERR_PTR(-ENOMEM);

	refcount_set(&supervisor->usage, 1);

	return supervisor;
}

void landlock_put_supervisor(struct landlock_supervisor *supervisor)
{
	struct landlock_committed_supervisor_rules *committed;

	might_sleep();
	if (supervisor && refcount_dec_and_test(&supervisor->usage)) {
		/*
		 * Since we are the last reference owner, nobody else can be trying
		 * to update or read our committed_rules, so we can just free it
		 * without locking.
		 */
		committed = rcu_dereference_protected(
			supervisor->committed_rules, true);
		put_committed_supervisor_rules(committed);
		kfree(supervisor);
	}
}

/**
 * landlock_commit_supervisor - Change the dynamic rules of a supervisor.
 *
 * @ruleset: The supervisor ruleset.  This is given to the supervisor user
 *           process from the initial landlock_create_ruleset() call.
 *
 * Atomically copy all rules and permissions from the user-accessible
 * supervisor ruleset to the committed rules of the supervisor
 * corresponding to it.  After this call, access checks against domains
 * using this supervisor will see the new rules.
 *
 * Returns: 0 on success, negative error code on failure.
 */
int landlock_commit_supervisor(struct landlock_ruleset *ruleset)
{
	struct landlock_supervisor *supervisor;
	struct landlock_committed_supervisor_rules *new_rules, *old_rules;
	int err;

	if (!ruleset || !ruleset->supervisor)
		return -EINVAL;

	supervisor = ruleset->supervisor;
	new_rules = create_committed_supervisor_rules();
	if (!new_rules)
		return -ENOMEM;

	mutex_lock(&ruleset->lock);

	err = landlock_copy_rules(&new_rules->rules, &ruleset->rules);
	if (err) {
		mutex_unlock(&ruleset->lock);
		/* We haven't exposed new_rules yet, no need to synchronize_rcu */
		put_committed_supervisor_rules(new_rules);
		return err;
	}
	new_rules->allowed_permission = ruleset->layer.allowed;
#ifdef CONFIG_SECURITY_LANDLOCK_LOG
	new_rules->quiet_permission = ruleset->quiet_permission;
#endif /* CONFIG_SECURITY_LANDLOCK_LOG */

	old_rules = rcu_replace_pointer(supervisor->committed_rules, new_rules,
					lockdep_is_held(&ruleset->lock));

	/* TODO: remove on submission */
	trace_printk("committed = %p\n", new_rules);
	{
		struct rb_node *node;

		trace_printk("landlock: dumping inode rules:\n");
		for (node = rb_first(&new_rules->rules.root_inode); node;
		     node = rb_next(node)) {
			struct landlock_rule *rule =
				rb_entry(node, struct landlock_rule, node);
			u32 i;

			trace_printk("  rule key=0x%lx num_layers=%u\n",
				     (unsigned long)rule->key.data,
				     rule->num_layers);
			for (i = 0; i < rule->num_layers; i++) {
				trace_printk(
					"    layer[%u]: level=%u access=0x%llx quiet=%d\n",
					i, rule->layers[i].level,
					(unsigned long long)rule->layers[i]
						.access,
					rule->layers[i].flags.quiet);
			}
		}
#if IS_ENABLED(CONFIG_INET)
		trace_printk("landlock: dumping net_port rules:\n");
		for (node = rb_first(&new_rules->rules.root_net_port); node;
		     node = rb_next(node)) {
			struct landlock_rule *rule =
				rb_entry(node, struct landlock_rule, node);
			u32 i;

			trace_printk("  rule key=0x%lx num_layers=%u\n",
				     (unsigned long)rule->key.data,
				     rule->num_layers);
			for (i = 0; i < rule->num_layers; i++) {
				trace_printk(
					"    layer[%u]: level=%u access=0x%llx quiet=%d\n",
					i, rule->layers[i].level,
					(unsigned long long)rule->layers[i]
						.access,
					rule->layers[i].flags.quiet);
			}
		}
#endif /* IS_ENABLED(CONFIG_INET) */
	}

	mutex_unlock(&ruleset->lock);

	/* Wait for all readers to finish, then free the old ruleset */
	if (old_rules) {
		synchronize_rcu();
		put_committed_supervisor_rules(old_rules);
	}

	return 0;
}

/**
 * landlock_capture_supervisor_committed_cache - Pre-capture committed
 *         supervisor rulesets
 *
 * Captures a snapshot of all the committed rules for each supervised layer
 * in a domain.  Caller does not need to hold RCU.
 *
 * This function captures the committed rulesets from the innermost layer
 * to the outermost layer sequentially and non-atomically.  This means that
 * if multiple supervised layers commit rules concurrently, the captured
 * snapshot is not guaranteed to be an atomic view of all layers.
 *
 * @domain: The domain
 * @cache: Output structure to store captured ruleset pointers (stack-allocated)
 */
void landlock_capture_supervisor_committed_cache(
	const struct landlock_domain *const domain,
	struct supervisor_committed_cache *cache)
{
	const struct landlock_hierarchy *hierarchy = domain->hierarchy;
	int layer;

	memset(cache, 0, sizeof(*cache));

	scoped_guard(rcu) {
		for (layer = domain->num_layers - 1; layer >= 0;
		     layer--, hierarchy = hierarchy->parent) {
			struct landlock_supervisor *supervisor;
			struct landlock_committed_supervisor_rules *committed;

			if (WARN_ON_ONCE(!hierarchy))
				break;
			supervisor = hierarchy->supervisor;
			if (!supervisor)
				continue;

			committed = landlock_get_supervisor_committed_rules_rcu(
				supervisor);
			if (committed)
				refcount_inc(&committed->usage);
			cache->rules[layer] = committed;
		}
	}
}

/**
 * landlock_release_supervisor_committed_cache - Release captured committed
 *         supervisor rulesets
 *
 * @cache: The cache to release.
 *
 * Decrements the reference count on all captured rulesets.  Must be called
 * after landlock_capture_supervisor_committed_cache() when the cache is no
 * longer needed.  This function might sleep due to freeing of landlock
 * rules.
 */
void landlock_release_supervisor_committed_cache(
	struct supervisor_committed_cache *cache)
{
	size_t i;

	might_sleep();
	for (i = 0; i < LANDLOCK_MAX_NUM_LAYERS; i++) {
		put_committed_supervisor_rules(cache->rules[i]);
		cache->rules[i] = NULL;
	}
}

/**
 * landlock_unmask_supervisor_layers - Remove the access right bits in
 *                                     @masks which are granted by
 *                                     supervisor rulesets of the
 *                                     corresponding layers in a domain.
 *
 * This is like landlock_unmask_layers(), except it operates on the
 * supervisor rulesets of each layer (if present).  Caller does not need to
 * hold RCU.
 *
 * @domain: The Landlock domain to check against.
 * @id: Identifier for the rule target (e.g. inode, port).
 * @masks: A matrix of unfulfilled access rights for each layer.
 * @cache: A pre-captured snapshot of all committed_rules pointers for
 *         atomicity of any single supervised layer across multiple checks
 *         (e.g. across a path walk).  This can be NULL if only one check
 *         is performed (e.g. for net ports), in which case the function
 *         will fetch committed rules of each supervised layer from
 *         @domain, from the innermost layer to the outermost layer.
 *
 * Returns: true if all unfulfilled accesses are satisfied by supervisor
 *          rulesets, false otherwise.
 */
bool landlock_unmask_supervisor_layers(
	const struct landlock_domain *const domain, const struct landlock_id id,
	struct layer_masks *const masks,
	const struct supervisor_committed_cache *cache)
{
	int layer;
	struct landlock_hierarchy *hierarchy;

	if (!masks)
		return true;

	if (!cache)
		hierarchy = domain->hierarchy;

	/*
	 * Technically we only need this if cache == NULL, but RCU is cheap
	 * enough to get to worth not complicating this code.
	 */
	guard(rcu)();

	for (layer = domain->num_layers - 1; layer >= 0; layer--) {
		struct landlock_committed_supervisor_rules *committed;

		if (WARN_ON_ONCE(!cache && !hierarchy))
			return false;

		/*
		 * If this layer already has all checked access allowed, there is
		 * no point in looking up the rule in the supervisor ruleset and
		 * unmasking it anymore.
		 */
		if (!masks->layers[layer].access) {
			if (!cache)
				hierarchy = hierarchy->parent;
			continue;
		}

		if (cache) {
			committed = cache->rules[layer];
		} else {
			committed = landlock_get_supervisor_committed_rules_rcu(
				hierarchy->supervisor);
			hierarchy = hierarchy->parent;
		}
		const struct landlock_rule *rule;

		/*
		 * Even though an unfulfilled layer that is not supervised means
		 * that the request necessarily won't be fulfilled after this
		 * function returns, we can't return early here even if that is the
		 * case, and must still unmask the supervisor rules of other
		 * layers.  The next pathwalk step may mean that the currently
		 * unfulfilled unsupervised layers could see rules which allows the
		 * request.
		 */
		if (!committed)
			continue;

		rule = landlock_find_rule(&committed->rules, id);
		if (!rule)
			continue;
		if (WARN_ON_ONCE(rule->num_layers != 1 ||
				 rule->layers[0].level != 0))
			return false;

		masks->layers[layer].access &= ~rule->layers[0].access;
#ifdef CONFIG_SECURITY_LANDLOCK_LOG
		if (rule->layers[0].flags.quiet)
			masks->layers[layer].quiet = true;
#endif /* CONFIG_SECURITY_LANDLOCK_LOG */
	}

	for (layer = 0; layer < ARRAY_SIZE(masks->layers); layer++) {
		if (masks->layers[layer].access)
			return false;
	}

	return true;
}

#ifdef CONFIG_SECURITY_LANDLOCK_KUNIT_TEST

#include <kunit/test.h>

static void release_test_object(struct landlock_object *const object)
	__releases(object->lock)
{
	spin_unlock(&object->lock);
}

static const struct landlock_object_underops test_underops = {
	.release = release_test_object,
};

static void put_test_object(void *object)
{
	landlock_put_object(object);
}

static void put_test_ruleset(void *ruleset)
{
	landlock_put_ruleset(ruleset);
}

static void release_test_cache(void *cache)
{
	landlock_release_supervisor_committed_cache(cache);
}

static int add_test_rule(struct landlock_ruleset *ruleset,
			 const struct landlock_id id, access_mask_t access)
{
	guard(mutex)(&ruleset->lock);
	return landlock_insert_rule(ruleset, id, access, 0);
}

static void test_committed_rule_snapshot(struct kunit *test)
{
	struct landlock_domain *domain;
	struct landlock_hierarchy hierarchy = {
		.has_supervisor = true,
	};
	struct landlock_ruleset *ruleset;
	struct landlock_supervisor *supervisor;
	struct landlock_object *object;
	struct supervisor_committed_cache *cache;
	struct landlock_committed_supervisor_rules *old;
	struct layer_masks masks = {};

	domain =
		kunit_kzalloc(test, struct_size(domain, layers, 1), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, domain);
	domain->num_layers = 1;
	domain->hierarchy = &hierarchy;

	cache = kunit_kzalloc(test, sizeof(*cache), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, cache);

	object = landlock_create_object(&test_underops, test);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, object);
	KUNIT_ASSERT_EQ(test, 0,
			kunit_add_action_or_reset(test, put_test_object,
						  object));

	ruleset = landlock_create_ruleset(LANDLOCK_ACCESS_FS_READ_FILE |
						  LANDLOCK_ACCESS_FS_WRITE_FILE,
					  0, 0, 0);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, ruleset);
	KUNIT_ASSERT_EQ(test, 0,
			kunit_add_action_or_reset(test, put_test_ruleset,
						  ruleset));

	supervisor = landlock_create_supervisor();
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, supervisor);
	ruleset->supervisor = supervisor;
	hierarchy.supervisor = supervisor;

	KUNIT_ASSERT_EQ(test, 0,
			kunit_add_action_or_reset(test, release_test_cache,
						  cache));

	const struct landlock_id id = {
		.type = LANDLOCK_KEY_INODE,
		.key.object = object,
	};

	landlock_capture_supervisor_committed_cache(domain, cache);
	KUNIT_ASSERT_EQ(test, 0,
			add_test_rule(ruleset, id,
				      LANDLOCK_ACCESS_FS_READ_FILE));
	KUNIT_ASSERT_EQ(test, 0, landlock_commit_supervisor(ruleset));
	masks.layers[0].access = LANDLOCK_ACCESS_FS_READ_FILE;
	/*
	 * Snapshot was captured before anything was committed, so should not
	 * see the READ_FILE grant.
	 */
	KUNIT_EXPECT_FALSE(test, landlock_unmask_supervisor_layers(
					 domain, id, &masks, cache));
	KUNIT_EXPECT_EQ(test, LANDLOCK_ACCESS_FS_READ_FILE,
			(access_mask_t)masks.layers[0].access);
	landlock_release_supervisor_committed_cache(cache);

	landlock_capture_supervisor_committed_cache(domain, cache);
	KUNIT_EXPECT_TRUE(test, landlock_unmask_supervisor_layers(
					domain, id, &masks, cache));
	KUNIT_EXPECT_EQ(test, 0, (access_mask_t)masks.layers[0].access);

	old = cache->rules[0];
	KUNIT_ASSERT_NOT_NULL(test, old);
	/* One ref from the struct supervisor, one from the snapshot */
	KUNIT_EXPECT_EQ(test, 2, refcount_read(&old->usage));

	KUNIT_ASSERT_EQ(test, 0,
			add_test_rule(ruleset, id,
				      LANDLOCK_ACCESS_FS_WRITE_FILE));
	KUNIT_ASSERT_EQ(test, 0, landlock_commit_supervisor(ruleset));
	KUNIT_EXPECT_EQ(test, 1, refcount_read(&old->usage));

	masks.layers[0].access = LANDLOCK_ACCESS_FS_READ_FILE |
				 LANDLOCK_ACCESS_FS_WRITE_FILE;
	KUNIT_EXPECT_FALSE(test, landlock_unmask_supervisor_layers(
					 domain, id, &masks, cache));
	KUNIT_EXPECT_EQ(test, LANDLOCK_ACCESS_FS_WRITE_FILE,
			(access_mask_t)masks.layers[0].access);

	/*
	 * Releasing the snapshot must drop the ref of objects held by the
	 * copied rules.
	 */
	KUNIT_EXPECT_EQ(test, 4, refcount_read(&object->usage));
	landlock_release_supervisor_committed_cache(cache);
	KUNIT_EXPECT_EQ(test, 3, refcount_read(&object->usage));

	/* A new snapshot should sees the newly committed rule. */
	landlock_capture_supervisor_committed_cache(domain, cache);
	masks.layers[0].access = LANDLOCK_ACCESS_FS_READ_FILE |
				 LANDLOCK_ACCESS_FS_WRITE_FILE;
	KUNIT_EXPECT_TRUE(test, landlock_unmask_supervisor_layers(
					domain, id, &masks, cache));
}

#if IS_ENABLED(CONFIG_INET)
static void test_unmask_supervisor_without_cache(struct kunit *test)
{
	struct landlock_domain *domain;
	struct landlock_hierarchy hierarchy = {
		.has_supervisor = true,
	};
	struct landlock_ruleset *ruleset;
	struct landlock_supervisor *supervisor;
	const struct landlock_id port_id = {
		.type = LANDLOCK_KEY_NET_PORT,
		.key.data = 1234,
	};
	struct layer_masks masks = {};

	domain =
		kunit_kzalloc(test, struct_size(domain, layers, 1), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, domain);
	domain->num_layers = 1;
	domain->hierarchy = &hierarchy;

	ruleset = landlock_create_ruleset(0, LANDLOCK_ACCESS_NET_BIND_TCP, 0,
					  0);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, ruleset);
	KUNIT_ASSERT_EQ(test, 0,
			kunit_add_action_or_reset(test, put_test_ruleset,
						  ruleset));

	supervisor = landlock_create_supervisor();
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, supervisor);
	ruleset->supervisor = supervisor;
	hierarchy.supervisor = supervisor;

	/* Before committing, adding a rule does not unmask it. */
	KUNIT_ASSERT_EQ(test, 0,
			add_test_rule(ruleset, port_id,
				      LANDLOCK_ACCESS_NET_BIND_TCP));
	masks.layers[0].access = LANDLOCK_ACCESS_NET_BIND_TCP;
	KUNIT_EXPECT_FALSE(test, landlock_unmask_supervisor_layers(
					 domain, port_id, &masks, NULL));
	KUNIT_EXPECT_EQ(test, LANDLOCK_ACCESS_NET_BIND_TCP,
			(access_mask_t)masks.layers[0].access);

	/* After committing, the port is unmasked. */
	KUNIT_ASSERT_EQ(test, 0, landlock_commit_supervisor(ruleset));
	KUNIT_EXPECT_TRUE(test, landlock_unmask_supervisor_layers(
					domain, port_id, &masks, NULL));
	KUNIT_EXPECT_EQ(test, 0, (access_mask_t)masks.layers[0].access);
}
#endif /* IS_ENABLED(CONFIG_INET) */

static struct kunit_case supervisor_test_cases[] = {
	KUNIT_CASE(test_committed_rule_snapshot),
#if IS_ENABLED(CONFIG_INET)
	KUNIT_CASE(test_unmask_supervisor_without_cache),
#endif /* IS_ENABLED(CONFIG_INET) */
	{}
};

static struct kunit_suite supervisor_test_suite = {
	.name = "landlock_supervisor",
	.test_cases = supervisor_test_cases,
};

kunit_test_suite(supervisor_test_suite);

#endif /* CONFIG_SECURITY_LANDLOCK_KUNIT_TEST */
