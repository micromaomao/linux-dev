ok so how about this for optional access notification:

You can never take away optional accesses on a fd, and when opened the allowed and quieted optional accesses on a fd is determined by the supervisor + supervisee ruleset rules. Then, when either
- a ftruncate or ioctl is attempted; or
- the open is done with O_TRUNC
then we will send a notification to the supervisor if the optional access is not quieted, store a pointer to either the file description or the landlock_file_security (most likely the file description unless we start adding a refcount to landlock_file_security) in the task_work's struct (will we leak if the task is SIGKILL'd?), ERESTARTNOINTR, then wait for the supervisor to respond. The supervisor can then decide whether this request is denied or allowed. If it is allowed, the landlock_file_security is updated and e.g. all future ftruncate / ioctl is allowed.

The vast majority of sandboxing applications will tie truncate with write access, so they will never have to handle the truncate optional access request, because you can only truncate on a writable fd, and if the fd is writable you must already have write access, and if the sandboxer promise to always allow truncate if write is allowed, you will also have truncate at file open time.

Yes, that design works well — and your observation about `O_WRONLY` + `TRUNCATE` makes the common case practically free. A few important kernel mechanics and edge cases to keep in mind when you design the notification series:

### 1. `SIGKILL` & `task_work` leaks: **No leak**
- Storing `get_file(file)` in the `task_work` struct is safe against `SIGKILL`: `do_exit()` unconditionally runs `exit_task_work`, so queued `task_work` callbacks always execute before the task finishes exiting.
- Inside the callback, check `fatal_signal_pending(current)` / `current->flags & PF_EXITING`, skip waiting for the supervisor, `fput(file)`, and free the `task_work` struct.
- Just handle the one case where `task_work_add()` itself fails (`-ESRCH` if `PF_EXITING` is already set) by calling `fput(file)` immediately in the hook.

### 2. `open(O_TRUNC)` behaves differently from `ftruncate()` / `ioctl()`
- Look at `do_open` → `handle_truncate`:
  - When opening a **newly created** file (`FMODE_CREATED`), VFS clears `O_TRUNC` and skips `handle_truncate()` altogether, so `O_CREAT | O_EXCL | O_TRUNC` won't trip over a restart.
  - When opening an **existing** file with `O_TRUNC`, `handle_truncate()` runs *after* `vfs_open_consume()`, and if `security_file_truncate()` returns `-ERESTARTNOINTR`, `path_openat()` **discards and frees that `struct file`**; the restarted `open()` allocates a **brand-new `struct file`** and runs `hook_file_open()` again.
- That means mutating `landlock_file(old_file)->allowed_access` **won't** help `open(O_TRUNC)` on restart — for `open(O_TRUNC)` to succeed after restart, either:
  - the supervisor must have updated the **supervisor ruleset** (granting `TRUNCATE` + commit), **or**
  - even cleaner: handle `O_TRUNC` directly in `hook_file_open()` (requiring `LANDLOCK_ACCESS_FS_TRUNCATE` as part of `open_access_request` when `file->f_flags & O_TRUNC`), so `open(O_TRUNC)` goes through the normal path-open notification flow and never opens-then-discards a `struct file`.

### 3. `ftruncate()` and `ioctl()` fit the `struct file` + `ERESTARTNOINTR` model cleanly
- Both `do_ftruncate` (`security_file_truncate()`) and `vfs_ioctl()` (`security_file_ioctl()`) call the LSM hook **before** mutating the file or invoking the driver's `.unlocked_ioctl`, so returning `-ERESTARTNOINTR` is side-effect-free and restart-safe.
- Mutating `landlock_file(file)` directly is also the only way an `allow` response can work for `ftruncate()` / `ioctl()` on an already-open fd (including unlinked fds where re-walking `file->f_path` wouldn't even match a ruleset rule).

### 4. Subtle details to watch when mutating `landlock_file(file)`
- **Concurrency / KCSAN:** Today `landlock_file(file)->allowed_access` is write-once in `hook_file_open()` and read locklessly in `hook_file_truncate` and `hook_file_ioctl_common`. Once `task_work` can grant bits on a live `struct file` (shared across threads or `fork()`), you'll need atomic updates (`atomic_or` / `READ_ONCE` or a tiny spinlock) so concurrent `ftruncate` + `ioctl` grants don't race or lose bits.
- **Multiple / nested layers & passed FDs (`file->f_cred`):** Remember `hook_file_truncate` and `hook_file_ioctl_common` enforce against `landlock_cred(file->f_cred)` (the opener's domain) and `landlock_file(file)->deny_masks`, not `current_cred()`. That actually works nicely:
  - Only notify supervisors for layers present in `deny_masks` for that optional access (and **do not** notify / allow if an unsupervised layer is also in `deny_masks`, since no supervisor can override it).
  - If two nested supervisors are both in `deny_masks`, clear each approving supervisor's layer bit from `deny_masks` and only set the bit in `allowed_access` once all denying layers have approved.
- **Quiet check:** Notice `landlock_file(file)->quiet_optional_accesses` is already stored per-file (under `CONFIG_SECURITY_LANDLOCK_LOG`), so checking whether the optional access is quieted before notifying is already O(1).
