// SPDX-License-Identifier: GPL-2.0
/*
 * Landlock tests - Mutable domains (supervisor) uAPI tests
 *
 * Copyright © 2024-2025 Tingmao Wang <m@maowtm.org>
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <unistd.h>

#include "common.h"

TEST(supervisor_create_ruleset)
{
	const struct landlock_ruleset_attr ruleset_attr = {
		.handled_access_fs = LANDLOCK_ACCESS_FS_READ_FILE |
				     LANDLOCK_ACCESS_FS_READ_DIR,
	};
	int supervisor_fd;

	supervisor_fd =
		landlock_create_ruleset(&ruleset_attr, sizeof(ruleset_attr),
					LANDLOCK_CREATE_RULESET_SUPERVISOR);
	if (supervisor_fd < 0 && errno == EOPNOTSUPP)
		SKIP(return, "Supervisor support is disabled");
	ASSERT_LE(0, supervisor_fd)
	{
		TH_LOG("Failed to create supervisor ruleset: %s",
		       strerror(errno));
	}

	ASSERT_EQ(0, close(supervisor_fd));
}

TEST(supervisor_get_supervisee)
{
	const struct landlock_ruleset_attr ruleset_attr = {
		.handled_access_fs = LANDLOCK_ACCESS_FS_READ_FILE |
				     LANDLOCK_ACCESS_FS_READ_DIR,
	};
	int supervisor_fd, supervisee_fd;

	supervisor_fd =
		landlock_create_ruleset(&ruleset_attr, sizeof(ruleset_attr),
					LANDLOCK_CREATE_RULESET_SUPERVISOR);
	if (supervisor_fd < 0 && errno == EOPNOTSUPP)
		SKIP(return, "Supervisor support is disabled");
	ASSERT_LE(0, supervisor_fd);

	/* Get supervisee ruleset via ioctl. */
	supervisee_fd =
		ioctl(supervisor_fd, LANDLOCK_IOCTL_GET_SUPERVISEE_RULESET, 0);
	ASSERT_LE(0, supervisee_fd)
	{
		TH_LOG("Failed to get supervisee ruleset: %s", strerror(errno));
	}

	ASSERT_EQ(0, close(supervisee_fd));
	ASSERT_EQ(0, close(supervisor_fd));
}

TEST(supervisor_get_supervisee_invalid_flags)
{
	const struct landlock_ruleset_attr ruleset_attr = {
		.handled_access_fs = LANDLOCK_ACCESS_FS_READ_FILE,
	};
	int supervisor_fd;

	supervisor_fd =
		landlock_create_ruleset(&ruleset_attr, sizeof(ruleset_attr),
					LANDLOCK_CREATE_RULESET_SUPERVISOR);
	if (supervisor_fd < 0 && errno == EOPNOTSUPP)
		SKIP(return, "Supervisor support is disabled");
	ASSERT_LE(0, supervisor_fd);

	/* Invalid flags should return EINVAL. */
	ASSERT_EQ(-1, ioctl(supervisor_fd,
			    LANDLOCK_IOCTL_GET_SUPERVISEE_RULESET, 1));
	ASSERT_EQ(EINVAL, errno);

	ASSERT_EQ(0, close(supervisor_fd));
}

TEST(supervisor_ioctl_on_regular_ruleset)
{
	const struct landlock_ruleset_attr ruleset_attr = {
		.handled_access_fs = LANDLOCK_ACCESS_FS_READ_FILE,
	};
	int ruleset_fd;

	/* Create a regular (non-supervisor) ruleset. */
	ruleset_fd =
		landlock_create_ruleset(&ruleset_attr, sizeof(ruleset_attr), 0);
	ASSERT_LE(0, ruleset_fd);

	/* Supervisor ioctls should fail on regular rulesets. */
	EXPECT_EQ(-1,
		  ioctl(ruleset_fd, LANDLOCK_IOCTL_GET_SUPERVISEE_RULESET, 0));
	EXPECT_EQ(ENOTTY, errno);

	EXPECT_EQ(-1, ioctl(ruleset_fd, LANDLOCK_IOCTL_COMMIT, 0));
	EXPECT_EQ(ENOTTY, errno);

	ASSERT_EQ(0, close(ruleset_fd));
}

TEST(supervisor_restrict_self_fails)
{
	const struct landlock_ruleset_attr ruleset_attr = {
		.handled_access_fs = LANDLOCK_ACCESS_FS_READ_FILE,
	};
	int supervisor_fd;

	supervisor_fd =
		landlock_create_ruleset(&ruleset_attr, sizeof(ruleset_attr),
					LANDLOCK_CREATE_RULESET_SUPERVISOR);
	if (supervisor_fd < 0 && errno == EOPNOTSUPP)
		SKIP(return, "Supervisor support is disabled");
	ASSERT_LE(0, supervisor_fd);

	/* Trying to use supervisor fd with restrict_self should fail. */
	ASSERT_EQ(0, prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
	ASSERT_EQ(-1, landlock_restrict_self(supervisor_fd, 0));
	ASSERT_EQ(EBADFD, errno);

	ASSERT_EQ(0, close(supervisor_fd));
}

TEST(supervisor_commit_ioctl)
{
	const struct landlock_ruleset_attr ruleset_attr = {
		.handled_access_fs = LANDLOCK_ACCESS_FS_READ_DIR,
	};
	struct landlock_path_beneath_attr path_beneath_attr = {
		.allowed_access = LANDLOCK_ACCESS_FS_READ_DIR,
	};
	int supervisor_fd, supervisee_fd;

	supervisor_fd = landlock_create_ruleset(
		&ruleset_attr, sizeof(ruleset_attr),
		LANDLOCK_CREATE_RULESET_SUPERVISOR);
	if (supervisor_fd < 0 && errno == EOPNOTSUPP)
		SKIP(return, "Supervisor support is disabled");
	ASSERT_LE(0, supervisor_fd);

	/* Non-zero arg must fail; empty repeated commits must succeed. */
	EXPECT_EQ(-1, ioctl(supervisor_fd, LANDLOCK_IOCTL_COMMIT, 1));
	EXPECT_EQ(EINVAL, errno);
	ASSERT_EQ(0, ioctl(supervisor_fd, LANDLOCK_IOCTL_COMMIT, 0));
	ASSERT_EQ(0, ioctl(supervisor_fd, LANDLOCK_IOCTL_COMMIT, 0));

	path_beneath_attr.parent_fd = open("/", O_PATH | O_CLOEXEC);
	ASSERT_LE(0, path_beneath_attr.parent_fd);
	ASSERT_EQ(0, landlock_add_rule(supervisor_fd, LANDLOCK_RULE_PATH_BENEATH,
				       &path_beneath_attr, 0));
	ASSERT_EQ(0, close(path_beneath_attr.parent_fd));
	ASSERT_EQ(0, ioctl(supervisor_fd, LANDLOCK_IOCTL_COMMIT, 0));

	/* rule_type=0 and unknown add_rule flags must fail. */
	EXPECT_EQ(-1, landlock_add_rule(supervisor_fd, 0, NULL, 0));
	EXPECT_EQ(EINVAL, errno);
	EXPECT_EQ(-1, landlock_add_rule(supervisor_fd, 0, NULL,
					LANDLOCK_ADD_RULE_INTERSECT << 1));
	EXPECT_EQ(EINVAL, errno);

	/* Supervisee ruleset fd must not accept commit ioctl. */
	supervisee_fd = ioctl(supervisor_fd,
			      LANDLOCK_IOCTL_GET_SUPERVISEE_RULESET, 0);
	ASSERT_LE(0, supervisee_fd);
	EXPECT_EQ(-1, ioctl(supervisee_fd, LANDLOCK_IOCTL_COMMIT, 0));
	EXPECT_EQ(ENOTTY, errno);

	ASSERT_EQ(0, close(supervisee_fd));
	ASSERT_EQ(0, close(supervisor_fd));
}

TEST(rule_type_zero_fails)
{
	const struct landlock_ruleset_attr ruleset_attr = {
		.handled_access_fs = LANDLOCK_ACCESS_FS_READ_FILE,
	};
	int ruleset_fd;

	ruleset_fd =
		landlock_create_ruleset(&ruleset_attr, sizeof(ruleset_attr), 0);
	ASSERT_LE(0, ruleset_fd);

	ASSERT_EQ(-1, landlock_add_rule(ruleset_fd, 0, NULL, 0));
	ASSERT_EQ(EINVAL, errno);

	ASSERT_EQ(0, close(ruleset_fd));
}

TEST(supervisor_multiple_supervisees)
{
	const struct landlock_ruleset_attr ruleset_attr = {
		.handled_access_fs = LANDLOCK_ACCESS_FS_READ_FILE,
	};
	int supervisor_fd, supervisee_fd1, supervisee_fd2;

	supervisor_fd =
		landlock_create_ruleset(&ruleset_attr, sizeof(ruleset_attr),
					LANDLOCK_CREATE_RULESET_SUPERVISOR);
	if (supervisor_fd < 0 && errno == EOPNOTSUPP)
		SKIP(return, "Supervisor support is disabled");
	ASSERT_LE(0, supervisor_fd);

	/* Get multiple supervisee rulesets from the same supervisor. */
	supervisee_fd1 =
		ioctl(supervisor_fd, LANDLOCK_IOCTL_GET_SUPERVISEE_RULESET, 0);
	ASSERT_LE(0, supervisee_fd1);

	supervisee_fd2 =
		ioctl(supervisor_fd, LANDLOCK_IOCTL_GET_SUPERVISEE_RULESET, 0);
	ASSERT_LE(0, supervisee_fd2);

	/* They should be different fds. */
	ASSERT_NE(supervisee_fd1, supervisee_fd2);

	ASSERT_EQ(0, close(supervisee_fd1));
	ASSERT_EQ(0, close(supervisee_fd2));
	ASSERT_EQ(0, close(supervisor_fd));
}

TEST(supervisor_duplicate_layer)
{
	const struct landlock_ruleset_attr attr = {
		.handled_access_fs = LANDLOCK_ACCESS_FS_READ_FILE,
	};
	int supervisor_fd, supervisee_fd1, supervisee_fd2, plain_fd;

	drop_caps(_metadata);

	supervisor_fd = landlock_create_ruleset(
		&attr, sizeof(attr), LANDLOCK_CREATE_RULESET_SUPERVISOR);
	if (supervisor_fd < 0 && errno == EOPNOTSUPP)
		SKIP(return, "Supervisor support is disabled");
	ASSERT_LE(0, supervisor_fd);

	supervisee_fd1 = ioctl(supervisor_fd,
			       LANDLOCK_IOCTL_GET_SUPERVISEE_RULESET, 0);
	ASSERT_LE(0, supervisee_fd1);

	supervisee_fd2 = ioctl(supervisor_fd,
			       LANDLOCK_IOCTL_GET_SUPERVISEE_RULESET, 0);
	ASSERT_LE(0, supervisee_fd2);

	plain_fd = landlock_create_ruleset(&attr, sizeof(attr), 0);
	ASSERT_LE(0, plain_fd);

	enforce_ruleset(_metadata, supervisee_fd1);

	/* Re-applying the same supervisee ruleset directly must fail. */
	ASSERT_EQ(-1, landlock_restrict_self(supervisee_fd1, 0));
	ASSERT_EQ(EINVAL, errno);

	/* Applying another supervisee from the same supervisor must fail. */
	ASSERT_EQ(-1, landlock_restrict_self(supervisee_fd2, 0));
	ASSERT_EQ(EINVAL, errno);

	/* Applying after an intervening unsupervised layer must still fail. */
	enforce_ruleset(_metadata, plain_fd);
	ASSERT_EQ(-1, landlock_restrict_self(supervisee_fd2, 0));
	ASSERT_EQ(EINVAL, errno);

	ASSERT_EQ(0, close(plain_fd));
	ASSERT_EQ(0, close(supervisee_fd2));
	ASSERT_EQ(0, close(supervisee_fd1));
	ASSERT_EQ(0, close(supervisor_fd));
}

TEST_HARNESS_MAIN
