// SPDX-License-Identifier: BSD-3-Clause
/*
 * File-based Landlock sandbox manager with supervisor support.
 *
 * This sandboxer reads rules from a configuration file and applies them as
 * supervisor rules.  The sandboxed process runs in a forked child, and the
 * parent monitors the config file for changes and reloads rules when the
 * file is modified.
 *
 * Copyright © 2026 Tingmao Wang <m@maowtm.org>
 */

#define _GNU_SOURCE
#define __SANE_USERSPACE_TYPES__
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/landlock.h>
#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef landlock_create_ruleset
static inline int
landlock_create_ruleset(const struct landlock_ruleset_attr *const attr,
			const size_t size, const __u32 flags)
{
	return syscall(__NR_landlock_create_ruleset, attr, size, flags);
}
#endif

#ifndef landlock_add_rule
static inline int landlock_add_rule(const int ruleset_fd,
				    const enum landlock_rule_type rule_type,
				    const void *const rule_attr,
				    const __u32 flags)
{
	return syscall(__NR_landlock_add_rule, ruleset_fd, rule_type, rule_attr,
		       flags);
}
#endif

#ifndef landlock_restrict_self
static inline int landlock_restrict_self(const int ruleset_fd,
					 const __u32 flags)
{
	return syscall(__NR_landlock_restrict_self, ruleset_fd, flags);
}
#endif

static inline int sys_pidfd_open(pid_t pid, unsigned int flags)
{
	return syscall(__NR_pidfd_open, pid, flags);
}

/* clang-format off */

#define ACCESS_FS_ROUGHLY_READ ( \
	LANDLOCK_ACCESS_FS_EXECUTE | \
	LANDLOCK_ACCESS_FS_READ_FILE | \
	LANDLOCK_ACCESS_FS_READ_DIR)

#define ACCESS_FS_ROUGHLY_WRITE ( \
	LANDLOCK_ACCESS_FS_WRITE_FILE | \
	LANDLOCK_ACCESS_FS_REMOVE_DIR | \
	LANDLOCK_ACCESS_FS_REMOVE_FILE | \
	LANDLOCK_ACCESS_FS_MAKE_CHAR | \
	LANDLOCK_ACCESS_FS_MAKE_DIR | \
	LANDLOCK_ACCESS_FS_MAKE_REG | \
	LANDLOCK_ACCESS_FS_MAKE_SOCK | \
	LANDLOCK_ACCESS_FS_MAKE_FIFO | \
	LANDLOCK_ACCESS_FS_MAKE_BLOCK | \
	LANDLOCK_ACCESS_FS_MAKE_SYM | \
	LANDLOCK_ACCESS_FS_REFER | \
	LANDLOCK_ACCESS_FS_TRUNCATE | \
	LANDLOCK_ACCESS_FS_IOCTL_DEV | \
	LANDLOCK_ACCESS_FS_RESOLVE_UNIX)

#define ACCESS_FILE ( \
	LANDLOCK_ACCESS_FS_EXECUTE | \
	LANDLOCK_ACCESS_FS_WRITE_FILE | \
	LANDLOCK_ACCESS_FS_READ_FILE | \
	LANDLOCK_ACCESS_FS_TRUNCATE | \
	LANDLOCK_ACCESS_FS_IOCTL_DEV | \
	LANDLOCK_ACCESS_FS_RESOLVE_UNIX)

/* clang-format on */

#define LANDLOCK_ABI_MIN 13
#define LANDLOCK_ABI_LAST 13
#define MAX_LINE_LENGTH 4096

/*
 * Tracks a single active rule in the supervisor ruleset.  We keep the O_PATH
 * fd open so we can update or remove the rule on later reloads without
 * re-resolving the path.
 */
struct rule_entry {
	__u64 access;
	int pathfd;
	bool should_keep;
	bool is_dir;
	char *pathname;
};

struct tracked_ruleset {
	size_t len;
	size_t cap;
	struct rule_entry *entries;
};

static struct rule_entry *tracked_ruleset_find(struct tracked_ruleset *rs,
					       const char *pathname)
{
	size_t i;

	for (i = 0; i < rs->len; i++) {
		if (strcmp(rs->entries[i].pathname, pathname) == 0)
			return &rs->entries[i];
	}
	return NULL;
}

static int tracked_ruleset_insert(struct tracked_ruleset *rs,
				  const struct rule_entry *entry)
{
	if (rs->len >= rs->cap) {
		size_t new_cap = rs->cap ? rs->cap * 2 : 8;
		struct rule_entry *new_entries;

		new_entries =
			realloc(rs->entries, new_cap * sizeof(*new_entries));
		if (!new_entries) {
			fprintf(stderr, "Out of memory\n");
			return -1;
		}
		rs->entries = new_entries;
		rs->cap = new_cap;
	}
	rs->entries[rs->len++] = *entry;
	return 0;
}

static void tracked_ruleset_cleanup(struct tracked_ruleset *rs)
{
	size_t i;

	for (i = 0; i < rs->len; i++) {
		if (rs->entries[i].pathfd >= 0)
			close(rs->entries[i].pathfd);
		free(rs->entries[i].pathname);
	}
	free(rs->entries);
	rs->entries = NULL;
	rs->len = 0;
	rs->cap = 0;
}

static const char *access_to_string(__u64 access)
{
	bool has_read = (access & ACCESS_FS_ROUGHLY_READ) != 0;
	bool has_write = (access & ACCESS_FS_ROUGHLY_WRITE) != 0;

	if (has_read && has_write)
		return "read-write";
	if (has_read)
		return "read";
	if (has_write)
		return "write";
	return "no";
}

static int parse_access_type(const char *access_type, __u64 *access)
{
	if (strcmp(access_type, "ro") == 0) {
		*access = ACCESS_FS_ROUGHLY_READ;
		return 0;
	}
	if (strcmp(access_type, "rw") == 0) {
		*access = ACCESS_FS_ROUGHLY_READ | ACCESS_FS_ROUGHLY_WRITE;
		return 0;
	}
	return -1;
}

static void update_existing_rule(int supervisor_fd, struct rule_entry *entry,
				 __u64 new_access)
{
	struct landlock_path_beneath_attr path_beneath = {
		.parent_fd = entry->pathfd,
	};
	__u64 added, removed;

	if (!entry->is_dir)
		new_access &= ACCESS_FILE;
	if (entry->access == new_access)
		return;

	path_beneath.allowed_access = new_access;
	added = new_access & ~entry->access;
	removed = entry->access & ~new_access;

	if (added) {
		if (landlock_add_rule(supervisor_fd, LANDLOCK_RULE_PATH_BENEATH,
				      &path_beneath, 0) < 0) {
			fprintf(stderr,
				"Error expanding access on %s: landlock_add_rule failed: %s\n",
				entry->pathname, strerror(errno));
		} else {
			entry->access |= added;
			fprintf(stderr, "supervisor: Added %s access for %s\n",
				access_to_string(added), entry->pathname);
		}
	}

	if (removed) {
		if (landlock_add_rule(supervisor_fd, LANDLOCK_RULE_PATH_BENEATH,
				      &path_beneath,
				      LANDLOCK_ADD_RULE_INTERSECT) < 0) {
			fprintf(stderr,
				"Error removing access on %s: landlock_add_rule failed: %s\n",
				entry->pathname, strerror(errno));
		} else {
			entry->access &= new_access;
			fprintf(stderr,
				"supervisor: Removed %s access for %s\n",
				access_to_string(removed), entry->pathname);
		}
	}
}

static void add_new_rule(int supervisor_fd, struct tracked_ruleset *tracked,
			 const char *path, __u64 new_access)
{
	struct landlock_path_beneath_attr path_beneath;
	struct rule_entry new_entry;
	struct stat statbuf;
	int pathfd;

	pathfd = open(path, O_PATH | O_CLOEXEC);
	if (pathfd < 0) {
		fprintf(stderr, "Warning: Failed to open \"%s\": %s\n", path,
			strerror(errno));
		return;
	}

	if (fstat(pathfd, &statbuf)) {
		fprintf(stderr, "Warning: Failed to stat \"%s\": %s\n", path,
			strerror(errno));
		close(pathfd);
		return;
	}

	new_entry.is_dir = S_ISDIR(statbuf.st_mode);
	if (!new_entry.is_dir)
		new_access &= ACCESS_FILE;

	new_entry.access = new_access;
	new_entry.pathfd = pathfd;
	new_entry.should_keep = true;
	new_entry.pathname = strdup(path);
	if (!new_entry.pathname) {
		fprintf(stderr, "Out of memory\n");
		close(pathfd);
		return;
	}

	path_beneath.parent_fd = pathfd;
	path_beneath.allowed_access = new_access;
	if (landlock_add_rule(supervisor_fd, LANDLOCK_RULE_PATH_BENEATH,
			      &path_beneath, 0) < 0) {
		fprintf(stderr,
			"Error adding access on %s: landlock_add_rule failed: %s\n",
			path, strerror(errno));
		free(new_entry.pathname);
		close(pathfd);
		return;
	}

	if (tracked_ruleset_insert(tracked, &new_entry) < 0) {
		free(new_entry.pathname);
		close(pathfd);
		return;
	}

	fprintf(stderr, "supervisor: Added %s access for %s\n",
		access_to_string(new_access), path);
}

/*
 * Load config file and incrementally update and commit supervisor rules.
 * Consumes @config_fd.
 */
static int load_and_apply_config(int config_fd, int supervisor_fd,
				 struct tracked_ruleset *tracked,
				 __u64 handled_access_fs)
{
	char line[MAX_LINE_LENGTH];
	size_t i, write_idx;
	FILE *f;

	f = fdopen(config_fd, "r");
	if (!f) {
		perror("Failed to open config file");
		close(config_fd);
		return -1;
	}

	/* Mark all existing rules as candidates for removal. */
	for (i = 0; i < tracked->len; i++)
		tracked->entries[i].should_keep = false;

	while (fgets(line, sizeof(line), f)) {
		struct rule_entry *entry;
		char access_type[16];
		char path[PATH_MAX];
		const char *p = line;
		__u64 new_access;

		while (isspace((unsigned char)*p))
			p++;
		if (*p == '\0' || *p == '#')
			continue;

		if (sscanf(p, "%15s %4095s", access_type, path) != 2) {
			fprintf(stderr, "Invalid config line: %s", line);
			continue;
		}

		if (parse_access_type(access_type, &new_access) < 0) {
			fprintf(stderr, "Unknown access type: %s\n",
				access_type);
			continue;
		}

		new_access &= handled_access_fs;

		entry = tracked_ruleset_find(tracked, path);
		if (entry) {
			entry->should_keep = true;
			update_existing_rule(supervisor_fd, entry, new_access);
		} else {
			add_new_rule(supervisor_fd, tracked, path, new_access);
		}
	}

	fclose(f);

	/* Remove rules that are no longer present in the config. */
	write_idx = 0;
	for (i = 0; i < tracked->len; i++) {
		struct rule_entry *entry = &tracked->entries[i];

		if (!entry->should_keep) {
			struct landlock_path_beneath_attr path_beneath = {
				.parent_fd = entry->pathfd,
				.allowed_access = 0,
			};

			if (landlock_add_rule(supervisor_fd,
					      LANDLOCK_RULE_PATH_BENEATH,
					      &path_beneath,
					      LANDLOCK_ADD_RULE_INTERSECT) <
			    0) {
				fprintf(stderr,
					"Error removing rule for %s: %s\n",
					entry->pathname, strerror(errno));
			} else {
				fprintf(stderr,
					"supervisor: Removed all access for %s\n",
					entry->pathname);
			}

			close(entry->pathfd);
			free(entry->pathname);
		} else {
			if (write_idx != i)
				tracked->entries[write_idx] = *entry;
			write_idx++;
		}
	}
	tracked->len = write_idx;

	if (ioctl(supervisor_fd, LANDLOCK_IOCTL_COMMIT, 0) < 0) {
		perror("Failed to commit supervisor rules");
		return -1;
	}

	fprintf(stderr, "supervisor: Config reloaded, %zu rules active\n",
		tracked->len);
	return 0;
}

/*
 * Set up (but not actually wait on) a one-shot inotify watch on
 * @config_path and open it for reading.  If @pidfd >= 0, tolerates brief
 * ENOENT from atomic-rename editors and returns immediately if the child
 * exits.
 */
static int open_and_watch_config(const char *config_path, int inotify_fd,
				 int pidfd)
{
	while (true) {
		int watchd, fd;

		watchd = inotify_add_watch(inotify_fd, config_path,
					   IN_CLOSE_WRITE | IN_MOVE_SELF |
						   IN_DELETE_SELF | IN_ONESHOT);
		if (watchd >= 0) {
			fd = open(config_path, O_RDONLY | O_CLOEXEC);
			if (fd >= 0)
				return fd;
			const int open_err = errno;

			inotify_rm_watch(inotify_fd, watchd);
			errno = open_err;
		}

		if (pidfd >= 0 && errno == ENOENT) {
			struct pollfd pfd = {
				.fd = pidfd,
				.events = POLLIN,
			};

			fprintf(stderr,
				"Waiting for config file \"%s\" to appear...\n",
				config_path);
			if (poll(&pfd, 1, 100) != 0)
				return -1;
			continue;
		}

		perror("Failed to watch/open config file");
		return -1;
	}
}

static void print_usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s <config_file> <command> [args...]\n"
		"\n"
		"Run <command> in a Landlock sandbox with rules from <config_file>.\n"
		"The sandboxer monitors the config file and reloads rules on changes.\n"
		"\n"
		"Config file format (one rule per line):\n"
		"  <access_type> <path>\n"
		"\n"
		"Where access_type is one of:\n"
		"  ro  - read-only access\n"
		"  rw  - read-write access\n"
		"\n"
		"Lines starting with # are comments.\n"
		"\n"
		"Example config file:\n"
		"  # Allow read-only access to system paths\n"
		"  ro /usr\n"
		"  ro /lib\n"
		"  ro /etc\n"
		"  # Allow read-write access to tmp\n"
		"  rw /tmp\n",
		prog);
}

static int check_abi(void)
{
	int abi;

	abi = landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
	if (abi < 0) {
		const int err = errno;

		perror("Failed to check Landlock compatibility");
		switch (err) {
		case ENOSYS:
			fprintf(stderr,
				"Hint: Landlock is not supported by the current kernel.\n");
			break;
		case EOPNOTSUPP:
			fprintf(stderr,
				"Hint: Landlock is currently disabled.\n");
			break;
		}
		return -1;
	}

	if (abi < LANDLOCK_ABI_MIN) {
		fprintf(stderr,
			"Error: Supervisor support requires ABI version %d or later (current: %d).\n",
			LANDLOCK_ABI_MIN, abi);
		return -1;
	}

	if (abi > LANDLOCK_ABI_LAST) {
		fprintf(stderr,
			"Hint: Update this sandboxer to leverage features in ABI version %d (instead of %d).\n",
			abi, LANDLOCK_ABI_LAST);
	}

	return 0;
}

int main(int argc, char *const argv[], char *const *const envp)
{
	const struct landlock_ruleset_attr ruleset_attr = {
		.handled_access_fs = ACCESS_FS_ROUGHLY_READ |
				     ACCESS_FS_ROUGHLY_WRITE,
	};
	struct tracked_ruleset tracked = {};
	int supervisor_fd = -1, supervisee_fd = -1;
	int inotify_fd = -1, pidfd = -1;
	const char *config_path, *cmd_path;
	char *const *cmd_argv;
	int config_fd, status, ret = 1;
	pid_t child = -1;

	if (argc < 3) {
		print_usage(argv[0]);
		return 1;
	}

	config_path = argv[1];
	cmd_path = argv[2];
	cmd_argv = argv + 2;

	if (check_abi() < 0)
		return 1;

	supervisor_fd =
		landlock_create_ruleset(&ruleset_attr, sizeof(ruleset_attr),
					LANDLOCK_CREATE_RULESET_SUPERVISOR);
	if (supervisor_fd < 0) {
		const int err = errno;

		perror("Failed to create supervisor ruleset");
		if (err == EOPNOTSUPP)
			fprintf(stderr,
				"Hint: Supervisor support is disabled in the current kernel.\n");
		return 1;
	}

	supervisee_fd =
		ioctl(supervisor_fd, LANDLOCK_IOCTL_GET_SUPERVISEE_RULESET, 0);
	if (supervisee_fd < 0) {
		perror("Failed to get supervisee ruleset");
		goto out;
	}

	inotify_fd = inotify_init1(IN_CLOEXEC);
	if (inotify_fd < 0) {
		perror("inotify_init1");
		goto out;
	}

	config_fd = open_and_watch_config(config_path, inotify_fd, -1);
	if (config_fd < 0)
		goto out;

	if (load_and_apply_config(config_fd, supervisor_fd, &tracked,
				  ruleset_attr.handled_access_fs) < 0)
		goto out;

	child = fork();
	if (child < 0) {
		perror("fork");
		goto out;
	}

	if (child == 0) {
		close(supervisor_fd);
		close(inotify_fd);

		if (landlock_restrict_self(
			    supervisee_fd,
			    LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS)) {
			perror("Failed to enforce ruleset");
			_exit(1);
		}
		close(supervisee_fd);

		fprintf(stderr, "Executing the sandboxed command...\n");
		execvpe(cmd_path, cmd_argv, envp);
		fprintf(stderr, "Failed to execute \"%s\": %s\n", cmd_path,
			strerror(errno));
		_exit(1);
	}

	close(supervisee_fd);
	supervisee_fd = -1;

	pidfd = sys_pidfd_open(child, 0);
	if (pidfd < 0) {
		perror("pidfd_open");
		goto out_wait;
	}

	fprintf(stderr, "Supervisor: Child process started (PID %d)\n", child);
	fprintf(stderr, "Supervisor: Monitoring config file for changes...\n");

	/* Monitor for config changes and child exit. */
	while (true) {
		struct pollfd fds[2] = {
			{ .fd = inotify_fd, .events = POLLIN },
			{ .fd = pidfd, .events = POLLIN },
		};
		union {
			struct inotify_event event;
			char buf[sizeof(struct inotify_event) + NAME_MAX + 1];
		} event_buf;
		int ready;

		ready = poll(fds, 2, -1);
		if (ready < 0) {
			if (errno == EINTR)
				continue;
			perror("poll");
			break;
		}

		if (fds[1].revents & POLLIN)
			break;

		if (!(fds[0].revents & POLLIN))
			continue;

		if (read(inotify_fd, event_buf.buf, sizeof(event_buf.buf)) <
			    0 &&
		    errno != EAGAIN) {
			perror("read inotify");
			break;
		}

		fprintf(stderr,
			"\nSupervisor: Config file changed, reloading rules...\n");

		config_fd = open_and_watch_config(config_path, inotify_fd,
						  pidfd);
		if (config_fd < 0)
			break;

		if (load_and_apply_config(config_fd, supervisor_fd, &tracked,
					  ruleset_attr.handled_access_fs) < 0)
			break;
	}

out_wait:
	if (waitpid(child, &status, 0) < 0) {
		perror("waitpid");
	} else if (WIFEXITED(status)) {
		fprintf(stderr, "Supervisor: Child exited with status %d\n",
			WEXITSTATUS(status));
		ret = WEXITSTATUS(status);
	} else if (WIFSIGNALED(status)) {
		fprintf(stderr, "Supervisor: Child killed by signal %d\n",
			WTERMSIG(status));
		ret = 128 + WTERMSIG(status);
	} else {
		ret = 0;
	}

out:
	tracked_ruleset_cleanup(&tracked);
	if (pidfd >= 0)
		close(pidfd);
	if (inotify_fd >= 0)
		close(inotify_fd);
	if (supervisee_fd >= 0)
		close(supervisee_fd);
	if (supervisor_fd >= 0)
		close(supervisor_fd);
	return ret;
}
