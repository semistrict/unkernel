/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Per-syscall direct exact-arity wasm64 ABI (`kw_sys_<name>`). */

#ifndef _WASM64_SYSCALL_ARCH_H
#define _WASM64_SYSCALL_ARCH_H

#define __SYSCALL_LL_E(x) (x)
#define __SYSCALL_LL_O(x) (x)

extern long kw_uk_syscall(long nr, long a0, long a1, long a2,
			  long a3, long a4, long a5);

/* Cancellation-point fast-path hooks (defined in src/thread/wasm64/kw_cp_fast.c). */
extern long (*__kw_cp_pre_fn)(long nr);
extern long (*__kw_cp_post_fn)(long nr, long r);

extern long kw_sys_io_setup(long a0, long a1);
extern long kw_sys_io_destroy(long a0);
extern long kw_sys_io_submit(long a0, long a1, long a2);
extern long kw_sys_io_cancel(long a0, long a1, long a2);
extern long kw_sys_io_getevents(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_setxattr(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_lsetxattr(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_fsetxattr(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_getxattr(long a0, long a1, long a2, long a3);
extern long kw_sys_lgetxattr(long a0, long a1, long a2, long a3);
extern long kw_sys_fgetxattr(long a0, long a1, long a2, long a3);
extern long kw_sys_listxattr(long a0, long a1, long a2);
extern long kw_sys_llistxattr(long a0, long a1, long a2);
extern long kw_sys_flistxattr(long a0, long a1, long a2);
extern long kw_sys_removexattr(long a0, long a1);
extern long kw_sys_lremovexattr(long a0, long a1);
extern long kw_sys_fremovexattr(long a0, long a1);
extern long kw_sys_getcwd(long a0, long a1);
extern long kw_sys_eventfd2(long a0, long a1);
extern long kw_sys_epoll_create1(long a0);
extern long kw_sys_epoll_ctl(long a0, long a1, long a2, long a3);
extern long kw_sys_epoll_pwait(long a0, long a1, long a2, long a3, long a4, long a5);
extern long kw_sys_dup(long a0);
extern long kw_sys_dup3(long a0, long a1, long a2);
extern long kw_sys_fcntl(long a0, long a1, long a2);
extern long kw_sys_inotify_init1(long a0);
extern long kw_sys_inotify_add_watch(long a0, long a1, long a2);
extern long kw_sys_inotify_rm_watch(long a0, long a1);
extern long kw_sys_ioctl(long a0, long a1, long a2);
extern long kw_sys_ioprio_set(long a0, long a1, long a2);
extern long kw_sys_ioprio_get(long a0, long a1);
extern long kw_sys_flock(long a0, long a1);
extern long kw_sys_mknodat(long a0, long a1, long a2, long a3);
extern long kw_sys_mkdirat(long a0, long a1, long a2);
extern long kw_sys_unlinkat(long a0, long a1, long a2);
extern long kw_sys_symlinkat(long a0, long a1, long a2);
extern long kw_sys_linkat(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_renameat(long a0, long a1, long a2, long a3);
extern long kw_sys_umount2(long a0, long a1);
extern long kw_sys_mount(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_pivot_root(long a0, long a1);
extern long kw_sys_statfs(long a0, long a1);
extern long kw_sys_fstatfs(long a0, long a1);
extern long kw_sys_truncate(long a0, long a1);
extern long kw_sys_ftruncate(long a0, long a1);
extern long kw_sys_fallocate(long a0, long a1, long a2, long a3);
extern long kw_sys_faccessat(long a0, long a1, long a2);
extern long kw_sys_chdir(long a0);
extern long kw_sys_fchdir(long a0);
extern long kw_sys_chroot(long a0);
extern long kw_sys_fchmod(long a0, long a1);
extern long kw_sys_fchmodat(long a0, long a1, long a2);
extern long kw_sys_fchownat(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_fchown(long a0, long a1, long a2);
extern long kw_sys_openat(long a0, long a1, long a2, long a3);
extern long kw_sys_close(long a0);
extern long kw_sys_vhangup(void);
extern long kw_sys_pipe2(long a0, long a1);
extern long kw_sys_quotactl(long a0, long a1, long a2, long a3);
extern long kw_sys_getdents64(long a0, long a1, long a2);
extern long kw_sys_lseek(long a0, long a1, long a2);
extern long kw_sys_read(long a0, long a1, long a2);
extern long kw_sys_write(long a0, long a1, long a2);
extern long kw_sys_readv(long a0, long a1, long a2);
extern long kw_sys_writev(long a0, long a1, long a2);
extern long kw_sys_pread64(long a0, long a1, long a2, long a3);
extern long kw_sys_pwrite64(long a0, long a1, long a2, long a3);
extern long kw_sys_preadv(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_pwritev(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_sendfile(long a0, long a1, long a2, long a3);
extern long kw_sys_pselect6(long a0, long a1, long a2, long a3, long a4, long a5);
extern long kw_sys_ppoll(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_signalfd4(long a0, long a1, long a2, long a3);
extern long kw_sys_vmsplice(long a0, long a1, long a2, long a3);
extern long kw_sys_splice(long a0, long a1, long a2, long a3, long a4, long a5);
extern long kw_sys_tee(long a0, long a1, long a2, long a3);
extern long kw_sys_readlinkat(long a0, long a1, long a2, long a3);
extern long kw_sys_newfstatat(long a0, long a1, long a2, long a3);
extern long kw_sys_fstat(long a0, long a1);
extern long kw_sys_sync(void);
extern long kw_sys_fsync(long a0);
extern long kw_sys_fdatasync(long a0);
extern long kw_sys_sync_file_range(long a0, long a1, long a2, long a3);
extern long kw_sys_timerfd_create(long a0, long a1);
extern long kw_sys_timerfd_settime(long a0, long a1, long a2, long a3);
extern long kw_sys_timerfd_gettime(long a0, long a1);
extern long kw_sys_utimensat(long a0, long a1, long a2, long a3);
extern long kw_sys_acct(long a0);
extern long kw_sys_capget(long a0, long a1);
extern long kw_sys_capset(long a0, long a1);
extern long kw_sys_personality(long a0);
extern long kw_sys_exit(long a0);
extern long kw_sys_exit_group(long a0);
extern long kw_sys_waitid(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_set_tid_address(long a0);
extern long kw_sys_unshare(long a0);
extern long kw_sys_futex(long a0, long a1, long a2, long a3, long a4, long a5);
extern long kw_sys_set_robust_list(long a0, long a1);
extern long kw_sys_get_robust_list(long a0, long a1, long a2);
extern long kw_sys_nanosleep(long a0, long a1);
extern long kw_sys_getitimer(long a0, long a1);
extern long kw_sys_setitimer(long a0, long a1, long a2);
extern long kw_sys_kexec_load(long a0, long a1, long a2, long a3);
extern long kw_sys_init_module(long a0, long a1, long a2);
extern long kw_sys_delete_module(long a0, long a1);
extern long kw_sys_timer_create(long a0, long a1, long a2);
extern long kw_sys_timer_gettime(long a0, long a1);
extern long kw_sys_timer_getoverrun(long a0);
extern long kw_sys_timer_settime(long a0, long a1, long a2, long a3);
extern long kw_sys_timer_delete(long a0);
extern long kw_sys_clock_settime(long a0, long a1);
extern long kw_sys_clock_gettime(long a0, long a1);
extern long kw_sys_clock_getres(long a0, long a1);
extern long kw_sys_clock_nanosleep(long a0, long a1, long a2, long a3);
extern long kw_sys_syslog(long a0, long a1, long a2);
extern long kw_sys_ptrace(long a0, long a1, long a2, long a3);
extern long kw_sys_sched_setparam(long a0, long a1);
extern long kw_sys_sched_setscheduler(long a0, long a1, long a2);
extern long kw_sys_sched_getscheduler(long a0);
extern long kw_sys_sched_getparam(long a0, long a1);
extern long kw_sys_sched_setaffinity(long a0, long a1, long a2);
extern long kw_sys_sched_getaffinity(long a0, long a1, long a2);
extern long kw_sys_sched_yield(void);
extern long kw_sys_sched_get_priority_max(long a0);
extern long kw_sys_sched_get_priority_min(long a0);
extern long kw_sys_sched_rr_get_interval(long a0, long a1);
extern long kw_sys_restart_syscall(void);
extern long kw_sys_kill(long a0, long a1);
extern long kw_sys_tkill(long a0, long a1);
extern long kw_sys_tgkill(long a0, long a1, long a2);
extern long kw_sys_sigaltstack(long a0, long a1);
extern long kw_sys_rt_sigsuspend(long a0, long a1);
extern long kw_sys_rt_sigaction(long a0, long a1, long a2, long a3);
extern long kw_sys_rt_sigprocmask(long a0, long a1, long a2, long a3);
extern long kw_sys_rt_sigpending(long a0, long a1);
extern long kw_sys_rt_sigtimedwait(long a0, long a1, long a2, long a3);
extern long kw_sys_rt_sigqueueinfo(long a0, long a1, long a2);
extern long kw_sys_rt_sigreturn(void);
extern long kw_sys_setpriority(long a0, long a1, long a2);
extern long kw_sys_getpriority(long a0, long a1);
extern long kw_sys_reboot(long a0, long a1, long a2, long a3);
extern long kw_sys_setregid(long a0, long a1);
extern long kw_sys_setgid(long a0);
extern long kw_sys_setreuid(long a0, long a1);
extern long kw_sys_setuid(long a0);
extern long kw_sys_setresuid(long a0, long a1, long a2);
extern long kw_sys_getresuid(long a0, long a1, long a2);
extern long kw_sys_setresgid(long a0, long a1, long a2);
extern long kw_sys_getresgid(long a0, long a1, long a2);
extern long kw_sys_setfsuid(long a0);
extern long kw_sys_setfsgid(long a0);
extern long kw_sys_times(long a0);
extern long kw_sys_setpgid(long a0, long a1);
extern long kw_sys_getpgid(long a0);
extern long kw_sys_getsid(long a0);
extern long kw_sys_setsid(void);
extern long kw_sys_getgroups(long a0, long a1);
extern long kw_sys_setgroups(long a0, long a1);
extern long kw_sys_uname(long a0);
extern long kw_sys_sethostname(long a0, long a1);
extern long kw_sys_setdomainname(long a0, long a1);
extern long kw_sys_getrlimit(long a0, long a1);
extern long kw_sys_setrlimit(long a0, long a1);
extern long kw_sys_getrusage(long a0, long a1);
extern long kw_sys_umask(long a0);
extern long kw_sys_prctl(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_getcpu(long a0, long a1, long a2);
extern long kw_sys_gettimeofday(long a0, long a1);
extern long kw_sys_settimeofday(long a0, long a1);
extern long kw_sys_adjtimex(long a0);
extern long kw_sys_getpid(void);
extern long kw_sys_getppid(void);
extern long kw_sys_getuid(void);
extern long kw_sys_geteuid(void);
extern long kw_sys_getgid(void);
extern long kw_sys_getegid(void);
extern long kw_sys_gettid(void);
extern long kw_sys_sysinfo(long a0);
extern long kw_sys_mq_open(long a0, long a1, long a2, long a3);
extern long kw_sys_mq_unlink(long a0);
extern long kw_sys_mq_timedsend(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_mq_timedreceive(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_mq_notify(long a0, long a1);
extern long kw_sys_mq_getsetattr(long a0, long a1, long a2);
extern long kw_sys_msgget(long a0, long a1);
extern long kw_sys_msgctl(long a0, long a1, long a2);
extern long kw_sys_msgrcv(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_msgsnd(long a0, long a1, long a2, long a3);
extern long kw_sys_semget(long a0, long a1, long a2);
extern long kw_sys_semctl(long a0, long a1, long a2, long a3);
extern long kw_sys_semtimedop(long a0, long a1, long a2, long a3);
extern long kw_sys_semop(long a0, long a1, long a2);
extern long kw_sys_shmget(long a0, long a1, long a2);
extern long kw_sys_shmctl(long a0, long a1, long a2);
extern long kw_sys_shmat(long a0, long a1, long a2);
extern long kw_sys_shmdt(long a0);
extern long kw_sys_socket(long a0, long a1, long a2);
extern long kw_sys_socketpair(long a0, long a1, long a2, long a3);
extern long kw_sys_bind(long a0, long a1, long a2);
extern long kw_sys_listen(long a0, long a1);
extern long kw_sys_accept(long a0, long a1, long a2);
extern long kw_sys_connect(long a0, long a1, long a2);
extern long kw_sys_getsockname(long a0, long a1, long a2);
extern long kw_sys_getpeername(long a0, long a1, long a2);
extern long kw_sys_sendto(long a0, long a1, long a2, long a3, long a4, long a5);
extern long kw_sys_recvfrom(long a0, long a1, long a2, long a3, long a4, long a5);
extern long kw_sys_setsockopt(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_getsockopt(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_shutdown(long a0, long a1);
extern long kw_sys_sendmsg(long a0, long a1, long a2);
extern long kw_sys_recvmsg(long a0, long a1, long a2);
extern long kw_sys_readahead(long a0, long a1, long a2);
extern long kw_sys_brk(long a0);
extern long kw_sys_munmap(long a0, long a1);
extern long kw_sys_mremap(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_add_key(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_request_key(long a0, long a1, long a2, long a3);
extern long kw_sys_keyctl(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_clone(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_execve(long a0, long a1, long a2);
extern long kw_sys_mmap(long a0, long a1, long a2, long a3, long a4, long a5);
extern long kw_sys_fadvise64(long a0, long a1, long a2, long a3);
extern long kw_sys_swapon(long a0, long a1);
extern long kw_sys_swapoff(long a0);
extern long kw_sys_mprotect(long a0, long a1, long a2);
extern long kw_sys_msync(long a0, long a1, long a2);
extern long kw_sys_mlock(long a0, long a1);
extern long kw_sys_munlock(long a0, long a1);
extern long kw_sys_mlockall(long a0);
extern long kw_sys_munlockall(void);
extern long kw_sys_mincore(long a0, long a1, long a2);
extern long kw_sys_madvise(long a0, long a1, long a2);
extern long kw_sys_remap_file_pages(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_mbind(long a0, long a1, long a2, long a3, long a4, long a5);
extern long kw_sys_get_mempolicy(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_set_mempolicy(long a0, long a1, long a2);
extern long kw_sys_migrate_pages(long a0, long a1, long a2, long a3);
extern long kw_sys_move_pages(long a0, long a1, long a2, long a3, long a4, long a5);
extern long kw_sys_rt_tgsigqueueinfo(long a0, long a1, long a2, long a3);
extern long kw_sys_perf_event_open(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_accept4(long a0, long a1, long a2, long a3);
extern long kw_sys_recvmmsg(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_wait4(long a0, long a1, long a2, long a3);
extern long kw_sys_prlimit64(long a0, long a1, long a2, long a3);
extern long kw_sys_fanotify_init(long a0, long a1);
extern long kw_sys_fanotify_mark(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_name_to_handle_at(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_open_by_handle_at(long a0, long a1, long a2);
extern long kw_sys_clock_adjtime(long a0, long a1);
extern long kw_sys_syncfs(long a0);
extern long kw_sys_setns(long a0, long a1);
extern long kw_sys_sendmmsg(long a0, long a1, long a2, long a3);
extern long kw_sys_process_vm_readv(long a0, long a1, long a2, long a3, long a4, long a5);
extern long kw_sys_process_vm_writev(long a0, long a1, long a2, long a3, long a4, long a5);
extern long kw_sys_kcmp(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_finit_module(long a0, long a1, long a2);
extern long kw_sys_sched_setattr(long a0, long a1, long a2);
extern long kw_sys_sched_getattr(long a0, long a1, long a2, long a3);
extern long kw_sys_renameat2(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_seccomp(long a0, long a1, long a2);
extern long kw_sys_getrandom(long a0, long a1, long a2);
extern long kw_sys_memfd_create(long a0, long a1);
extern long kw_sys_bpf(long a0, long a1, long a2);
extern long kw_sys_execveat(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_userfaultfd(long a0);
extern long kw_sys_membarrier(long a0, long a1, long a2);
extern long kw_sys_mlock2(long a0, long a1, long a2);
extern long kw_sys_copy_file_range(long a0, long a1, long a2, long a3, long a4, long a5);
extern long kw_sys_preadv2(long a0, long a1, long a2, long a3, long a4, long a5);
extern long kw_sys_pwritev2(long a0, long a1, long a2, long a3, long a4, long a5);
extern long kw_sys_pkey_mprotect(long a0, long a1, long a2, long a3);
extern long kw_sys_pkey_alloc(long a0, long a1);
extern long kw_sys_pkey_free(long a0);
extern long kw_sys_statx(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_io_pgetevents(long a0, long a1, long a2, long a3, long a4, long a5);
extern long kw_sys_rseq(long a0, long a1, long a2, long a3);
extern long kw_sys_kexec_file_load(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_pidfd_send_signal(long a0, long a1, long a2, long a3);
extern long kw_sys_io_uring_setup(long a0, long a1);
extern long kw_sys_io_uring_enter(long a0, long a1, long a2, long a3, long a4, long a5);
extern long kw_sys_io_uring_register(long a0, long a1, long a2, long a3);
extern long kw_sys_open_tree(long a0, long a1, long a2);
extern long kw_sys_move_mount(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_fsopen(long a0, long a1);
extern long kw_sys_fsconfig(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_fsmount(long a0, long a1, long a2);
extern long kw_sys_fspick(long a0, long a1, long a2);
extern long kw_sys_pidfd_open(long a0, long a1);
extern long kw_sys_clone3(long a0, long a1);
extern long kw_sys_close_range(long a0, long a1, long a2);
extern long kw_sys_openat2(long a0, long a1, long a2, long a3);
extern long kw_sys_pidfd_getfd(long a0, long a1, long a2);
extern long kw_sys_faccessat2(long a0, long a1, long a2, long a3);
extern long kw_sys_process_madvise(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_epoll_pwait2(long a0, long a1, long a2, long a3, long a4, long a5);
extern long kw_sys_mount_setattr(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_quotactl_fd(long a0, long a1, long a2, long a3);
extern long kw_sys_landlock_create_ruleset(long a0, long a1, long a2);
extern long kw_sys_landlock_add_rule(long a0, long a1, long a2, long a3);
extern long kw_sys_landlock_restrict_self(long a0, long a1);
extern long kw_sys_memfd_secret(long a0);
extern long kw_sys_process_mrelease(long a0, long a1);
extern long kw_sys_futex_waitv(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_set_mempolicy_home_node(long a0, long a1, long a2, long a3);
extern long kw_sys_cachestat(long a0, long a1, long a2, long a3);
extern long kw_sys_fchmodat2(long a0, long a1, long a2, long a3);
extern long kw_sys_map_shadow_stack(long a0, long a1, long a2);
extern long kw_sys_futex_wake(long a0, long a1, long a2, long a3);
extern long kw_sys_futex_wait(long a0, long a1, long a2, long a3, long a4, long a5);
extern long kw_sys_futex_requeue(long a0, long a1, long a2, long a3);
extern long kw_sys_statmount(long a0, long a1, long a2, long a3);
extern long kw_sys_listmount(long a0, long a1, long a2, long a3);
extern long kw_sys_lsm_get_self_attr(long a0, long a1, long a2, long a3);
extern long kw_sys_lsm_set_self_attr(long a0, long a1, long a2, long a3);
extern long kw_sys_lsm_list_modules(long a0, long a1, long a2);
extern long kw_sys_mseal(long a0, long a1, long a2);
extern long kw_sys_setxattrat(long a0, long a1, long a2, long a3, long a4, long a5);
extern long kw_sys_getxattrat(long a0, long a1, long a2, long a3, long a4, long a5);
extern long kw_sys_listxattrat(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_removexattrat(long a0, long a1, long a2, long a3);
extern long kw_sys_open_tree_attr(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_file_getattr(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_file_setattr(long a0, long a1, long a2, long a3, long a4);
extern long kw_sys_listns(long a0, long a1, long a2, long a3);
extern long kw_sys_rseq_slice_yield(void);
extern long kw_sys_fchroot(long a0, long a1);

#if defined(__OPTIMIZE__) && !defined(KW_UK_LEGACY_SYSCALL)
static __attribute__((always_inline)) inline long
__kw_sys_const(long n, long a, long b, long c, long d, long e, long f)
{
	switch (n) {
	case 0: return kw_sys_io_setup(a, b);
	case 1: return kw_sys_io_destroy(a);
	case 2: return kw_sys_io_submit(a, b, c);
	case 3: return kw_sys_io_cancel(a, b, c);
	case 4: return kw_sys_io_getevents(a, b, c, d, e);
	case 5: return kw_sys_setxattr(a, b, c, d, e);
	case 6: return kw_sys_lsetxattr(a, b, c, d, e);
	case 7: return kw_sys_fsetxattr(a, b, c, d, e);
	case 8: return kw_sys_getxattr(a, b, c, d);
	case 9: return kw_sys_lgetxattr(a, b, c, d);
	case 10: return kw_sys_fgetxattr(a, b, c, d);
	case 11: return kw_sys_listxattr(a, b, c);
	case 12: return kw_sys_llistxattr(a, b, c);
	case 13: return kw_sys_flistxattr(a, b, c);
	case 14: return kw_sys_removexattr(a, b);
	case 15: return kw_sys_lremovexattr(a, b);
	case 16: return kw_sys_fremovexattr(a, b);
	case 17: return kw_sys_getcwd(a, b);
	case 19: return kw_sys_eventfd2(a, b);
	case 20: return kw_sys_epoll_create1(a);
	case 21: return kw_sys_epoll_ctl(a, b, c, d);
	case 22: return kw_sys_epoll_pwait(a, b, c, d, e, f);
	case 23: return kw_sys_dup(a);
	case 24: return kw_sys_dup3(a, b, c);
	case 25: return kw_sys_fcntl(a, b, c);
	case 26: return kw_sys_inotify_init1(a);
	case 27: return kw_sys_inotify_add_watch(a, b, c);
	case 28: return kw_sys_inotify_rm_watch(a, b);
	case 29: return kw_sys_ioctl(a, b, c);
	case 30: return kw_sys_ioprio_set(a, b, c);
	case 31: return kw_sys_ioprio_get(a, b);
	case 32: return kw_sys_flock(a, b);
	case 33: return kw_sys_mknodat(a, b, c, d);
	case 34: return kw_sys_mkdirat(a, b, c);
	case 35: return kw_sys_unlinkat(a, b, c);
	case 36: return kw_sys_symlinkat(a, b, c);
	case 37: return kw_sys_linkat(a, b, c, d, e);
	case 38: return kw_sys_renameat(a, b, c, d);
	case 39: return kw_sys_umount2(a, b);
	case 40: return kw_sys_mount(a, b, c, d, e);
	case 41: return kw_sys_pivot_root(a, b);
	case 43: return kw_sys_statfs(a, b);
	case 44: return kw_sys_fstatfs(a, b);
	case 45: return kw_sys_truncate(a, b);
	case 46: return kw_sys_ftruncate(a, b);
	case 47: return kw_sys_fallocate(a, b, c, d);
	case 48: return kw_sys_faccessat(a, b, c);
	case 49: return kw_sys_chdir(a);
	case 50: return kw_sys_fchdir(a);
	case 51: return kw_sys_chroot(a);
	case 52: return kw_sys_fchmod(a, b);
	case 53: return kw_sys_fchmodat(a, b, c);
	case 54: return kw_sys_fchownat(a, b, c, d, e);
	case 55: return kw_sys_fchown(a, b, c);
	case 56: return kw_sys_openat(a, b, c, d);
	case 57: return kw_sys_close(a);
	case 58: return kw_sys_vhangup();
	case 59: return kw_sys_pipe2(a, b);
	case 60: return kw_sys_quotactl(a, b, c, d);
	case 61: return kw_sys_getdents64(a, b, c);
	case 62: return kw_sys_lseek(a, b, c);
	case 63: return kw_sys_read(a, b, c);
	case 64: return kw_sys_write(a, b, c);
	case 65: return kw_sys_readv(a, b, c);
	case 66: return kw_sys_writev(a, b, c);
	case 67: return kw_sys_pread64(a, b, c, d);
	case 68: return kw_sys_pwrite64(a, b, c, d);
	case 69: return kw_sys_preadv(a, b, c, d, e);
	case 70: return kw_sys_pwritev(a, b, c, d, e);
	case 71: return kw_sys_sendfile(a, b, c, d);
	case 72: return kw_sys_pselect6(a, b, c, d, e, f);
	case 73: return kw_sys_ppoll(a, b, c, d, e);
	case 74: return kw_sys_signalfd4(a, b, c, d);
	case 75: return kw_sys_vmsplice(a, b, c, d);
	case 76: return kw_sys_splice(a, b, c, d, e, f);
	case 77: return kw_sys_tee(a, b, c, d);
	case 78: return kw_sys_readlinkat(a, b, c, d);
	case 79: return kw_sys_newfstatat(a, b, c, d);
	case 80: return kw_sys_fstat(a, b);
	case 81: return kw_sys_sync();
	case 82: return kw_sys_fsync(a);
	case 83: return kw_sys_fdatasync(a);
	case 84: return kw_sys_sync_file_range(a, b, c, d);
	case 85: return kw_sys_timerfd_create(a, b);
	case 86: return kw_sys_timerfd_settime(a, b, c, d);
	case 87: return kw_sys_timerfd_gettime(a, b);
	case 88: return kw_sys_utimensat(a, b, c, d);
	case 89: return kw_sys_acct(a);
	case 90: return kw_sys_capget(a, b);
	case 91: return kw_sys_capset(a, b);
	case 92: return kw_sys_personality(a);
	case 93: return kw_sys_exit(a);
	case 94: return kw_sys_exit_group(a);
	case 95: return kw_sys_waitid(a, b, c, d, e);
	case 96: return kw_sys_set_tid_address(a);
	case 97: return kw_sys_unshare(a);
	case 98: return kw_sys_futex(a, b, c, d, e, f);
	case 99: return kw_sys_set_robust_list(a, b);
	case 100: return kw_sys_get_robust_list(a, b, c);
	case 101: return kw_sys_nanosleep(a, b);
	case 102: return kw_sys_getitimer(a, b);
	case 103: return kw_sys_setitimer(a, b, c);
	case 104: return kw_sys_kexec_load(a, b, c, d);
	case 105: return kw_sys_init_module(a, b, c);
	case 106: return kw_sys_delete_module(a, b);
	case 107: return kw_sys_timer_create(a, b, c);
	case 108: return kw_sys_timer_gettime(a, b);
	case 109: return kw_sys_timer_getoverrun(a);
	case 110: return kw_sys_timer_settime(a, b, c, d);
	case 111: return kw_sys_timer_delete(a);
	case 112: return kw_sys_clock_settime(a, b);
	case 113: return kw_sys_clock_gettime(a, b);
	case 114: return kw_sys_clock_getres(a, b);
	case 115: return kw_sys_clock_nanosleep(a, b, c, d);
	case 116: return kw_sys_syslog(a, b, c);
	case 117: return kw_sys_ptrace(a, b, c, d);
	case 118: return kw_sys_sched_setparam(a, b);
	case 119: return kw_sys_sched_setscheduler(a, b, c);
	case 120: return kw_sys_sched_getscheduler(a);
	case 121: return kw_sys_sched_getparam(a, b);
	case 122: return kw_sys_sched_setaffinity(a, b, c);
	case 123: return kw_sys_sched_getaffinity(a, b, c);
	case 124: return kw_sys_sched_yield();
	case 125: return kw_sys_sched_get_priority_max(a);
	case 126: return kw_sys_sched_get_priority_min(a);
	case 127: return kw_sys_sched_rr_get_interval(a, b);
	case 128: return kw_sys_restart_syscall();
	case 129: return kw_sys_kill(a, b);
	case 130: return kw_sys_tkill(a, b);
	case 131: return kw_sys_tgkill(a, b, c);
	case 132: return kw_sys_sigaltstack(a, b);
	case 133: return kw_sys_rt_sigsuspend(a, b);
	case 134: return kw_sys_rt_sigaction(a, b, c, d);
	case 135: return kw_sys_rt_sigprocmask(a, b, c, d);
	case 136: return kw_sys_rt_sigpending(a, b);
	case 137: return kw_sys_rt_sigtimedwait(a, b, c, d);
	case 138: return kw_sys_rt_sigqueueinfo(a, b, c);
	case 139: return kw_sys_rt_sigreturn();
	case 140: return kw_sys_setpriority(a, b, c);
	case 141: return kw_sys_getpriority(a, b);
	case 142: return kw_sys_reboot(a, b, c, d);
	case 143: return kw_sys_setregid(a, b);
	case 144: return kw_sys_setgid(a);
	case 145: return kw_sys_setreuid(a, b);
	case 146: return kw_sys_setuid(a);
	case 147: return kw_sys_setresuid(a, b, c);
	case 148: return kw_sys_getresuid(a, b, c);
	case 149: return kw_sys_setresgid(a, b, c);
	case 150: return kw_sys_getresgid(a, b, c);
	case 151: return kw_sys_setfsuid(a);
	case 152: return kw_sys_setfsgid(a);
	case 153: return kw_sys_times(a);
	case 154: return kw_sys_setpgid(a, b);
	case 155: return kw_sys_getpgid(a);
	case 156: return kw_sys_getsid(a);
	case 157: return kw_sys_setsid();
	case 158: return kw_sys_getgroups(a, b);
	case 159: return kw_sys_setgroups(a, b);
	case 160: return kw_sys_uname(a);
	case 161: return kw_sys_sethostname(a, b);
	case 162: return kw_sys_setdomainname(a, b);
	case 163: return kw_sys_getrlimit(a, b);
	case 164: return kw_sys_setrlimit(a, b);
	case 165: return kw_sys_getrusage(a, b);
	case 166: return kw_sys_umask(a);
	case 167: return kw_sys_prctl(a, b, c, d, e);
	case 168: return kw_sys_getcpu(a, b, c);
	case 169: return kw_sys_gettimeofday(a, b);
	case 170: return kw_sys_settimeofday(a, b);
	case 171: return kw_sys_adjtimex(a);
	case 172: return kw_sys_getpid();
	case 173: return kw_sys_getppid();
	case 174: return kw_sys_getuid();
	case 175: return kw_sys_geteuid();
	case 176: return kw_sys_getgid();
	case 177: return kw_sys_getegid();
	case 178: return kw_sys_gettid();
	case 179: return kw_sys_sysinfo(a);
	case 180: return kw_sys_mq_open(a, b, c, d);
	case 181: return kw_sys_mq_unlink(a);
	case 182: return kw_sys_mq_timedsend(a, b, c, d, e);
	case 183: return kw_sys_mq_timedreceive(a, b, c, d, e);
	case 184: return kw_sys_mq_notify(a, b);
	case 185: return kw_sys_mq_getsetattr(a, b, c);
	case 186: return kw_sys_msgget(a, b);
	case 187: return kw_sys_msgctl(a, b, c);
	case 188: return kw_sys_msgrcv(a, b, c, d, e);
	case 189: return kw_sys_msgsnd(a, b, c, d);
	case 190: return kw_sys_semget(a, b, c);
	case 191: return kw_sys_semctl(a, b, c, d);
	case 192: return kw_sys_semtimedop(a, b, c, d);
	case 193: return kw_sys_semop(a, b, c);
	case 194: return kw_sys_shmget(a, b, c);
	case 195: return kw_sys_shmctl(a, b, c);
	case 196: return kw_sys_shmat(a, b, c);
	case 197: return kw_sys_shmdt(a);
	case 198: return kw_sys_socket(a, b, c);
	case 199: return kw_sys_socketpair(a, b, c, d);
	case 200: return kw_sys_bind(a, b, c);
	case 201: return kw_sys_listen(a, b);
	case 202: return kw_sys_accept(a, b, c);
	case 203: return kw_sys_connect(a, b, c);
	case 204: return kw_sys_getsockname(a, b, c);
	case 205: return kw_sys_getpeername(a, b, c);
	case 206: return kw_sys_sendto(a, b, c, d, e, f);
	case 207: return kw_sys_recvfrom(a, b, c, d, e, f);
	case 208: return kw_sys_setsockopt(a, b, c, d, e);
	case 209: return kw_sys_getsockopt(a, b, c, d, e);
	case 210: return kw_sys_shutdown(a, b);
	case 211: return kw_sys_sendmsg(a, b, c);
	case 212: return kw_sys_recvmsg(a, b, c);
	case 213: return kw_sys_readahead(a, b, c);
	case 214: return kw_sys_brk(a);
	case 215: return kw_sys_munmap(a, b);
	case 216: return kw_sys_mremap(a, b, c, d, e);
	case 217: return kw_sys_add_key(a, b, c, d, e);
	case 218: return kw_sys_request_key(a, b, c, d);
	case 219: return kw_sys_keyctl(a, b, c, d, e);
	case 220: return kw_sys_clone(a, b, c, d, e);
	case 221: return kw_sys_execve(a, b, c);
	case 222: return kw_sys_mmap(a, b, c, d, e, f);
	case 223: return kw_sys_fadvise64(a, b, c, d);
	case 224: return kw_sys_swapon(a, b);
	case 225: return kw_sys_swapoff(a);
	case 226: return kw_sys_mprotect(a, b, c);
	case 227: return kw_sys_msync(a, b, c);
	case 228: return kw_sys_mlock(a, b);
	case 229: return kw_sys_munlock(a, b);
	case 230: return kw_sys_mlockall(a);
	case 231: return kw_sys_munlockall();
	case 232: return kw_sys_mincore(a, b, c);
	case 233: return kw_sys_madvise(a, b, c);
	case 234: return kw_sys_remap_file_pages(a, b, c, d, e);
	case 235: return kw_sys_mbind(a, b, c, d, e, f);
	case 236: return kw_sys_get_mempolicy(a, b, c, d, e);
	case 237: return kw_sys_set_mempolicy(a, b, c);
	case 238: return kw_sys_migrate_pages(a, b, c, d);
	case 239: return kw_sys_move_pages(a, b, c, d, e, f);
	case 240: return kw_sys_rt_tgsigqueueinfo(a, b, c, d);
	case 241: return kw_sys_perf_event_open(a, b, c, d, e);
	case 242: return kw_sys_accept4(a, b, c, d);
	case 243: return kw_sys_recvmmsg(a, b, c, d, e);
	case 260: return kw_sys_wait4(a, b, c, d);
	case 261: return kw_sys_prlimit64(a, b, c, d);
	case 262: return kw_sys_fanotify_init(a, b);
	case 263: return kw_sys_fanotify_mark(a, b, c, d, e);
	case 264: return kw_sys_name_to_handle_at(a, b, c, d, e);
	case 265: return kw_sys_open_by_handle_at(a, b, c);
	case 266: return kw_sys_clock_adjtime(a, b);
	case 267: return kw_sys_syncfs(a);
	case 268: return kw_sys_setns(a, b);
	case 269: return kw_sys_sendmmsg(a, b, c, d);
	case 270: return kw_sys_process_vm_readv(a, b, c, d, e, f);
	case 271: return kw_sys_process_vm_writev(a, b, c, d, e, f);
	case 272: return kw_sys_kcmp(a, b, c, d, e);
	case 273: return kw_sys_finit_module(a, b, c);
	case 274: return kw_sys_sched_setattr(a, b, c);
	case 275: return kw_sys_sched_getattr(a, b, c, d);
	case 276: return kw_sys_renameat2(a, b, c, d, e);
	case 277: return kw_sys_seccomp(a, b, c);
	case 278: return kw_sys_getrandom(a, b, c);
	case 279: return kw_sys_memfd_create(a, b);
	case 280: return kw_sys_bpf(a, b, c);
	case 281: return kw_sys_execveat(a, b, c, d, e);
	case 282: return kw_sys_userfaultfd(a);
	case 283: return kw_sys_membarrier(a, b, c);
	case 284: return kw_sys_mlock2(a, b, c);
	case 285: return kw_sys_copy_file_range(a, b, c, d, e, f);
	case 286: return kw_sys_preadv2(a, b, c, d, e, f);
	case 287: return kw_sys_pwritev2(a, b, c, d, e, f);
	case 288: return kw_sys_pkey_mprotect(a, b, c, d);
	case 289: return kw_sys_pkey_alloc(a, b);
	case 290: return kw_sys_pkey_free(a);
	case 291: return kw_sys_statx(a, b, c, d, e);
	case 292: return kw_sys_io_pgetevents(a, b, c, d, e, f);
	case 293: return kw_sys_rseq(a, b, c, d);
	case 294: return kw_sys_kexec_file_load(a, b, c, d, e);
	case 424: return kw_sys_pidfd_send_signal(a, b, c, d);
	case 425: return kw_sys_io_uring_setup(a, b);
	case 426: return kw_sys_io_uring_enter(a, b, c, d, e, f);
	case 427: return kw_sys_io_uring_register(a, b, c, d);
	case 428: return kw_sys_open_tree(a, b, c);
	case 429: return kw_sys_move_mount(a, b, c, d, e);
	case 430: return kw_sys_fsopen(a, b);
	case 431: return kw_sys_fsconfig(a, b, c, d, e);
	case 432: return kw_sys_fsmount(a, b, c);
	case 433: return kw_sys_fspick(a, b, c);
	case 434: return kw_sys_pidfd_open(a, b);
	case 435: return kw_sys_clone3(a, b);
	case 436: return kw_sys_close_range(a, b, c);
	case 437: return kw_sys_openat2(a, b, c, d);
	case 438: return kw_sys_pidfd_getfd(a, b, c);
	case 439: return kw_sys_faccessat2(a, b, c, d);
	case 440: return kw_sys_process_madvise(a, b, c, d, e);
	case 441: return kw_sys_epoll_pwait2(a, b, c, d, e, f);
	case 442: return kw_sys_mount_setattr(a, b, c, d, e);
	case 443: return kw_sys_quotactl_fd(a, b, c, d);
	case 444: return kw_sys_landlock_create_ruleset(a, b, c);
	case 445: return kw_sys_landlock_add_rule(a, b, c, d);
	case 446: return kw_sys_landlock_restrict_self(a, b);
	case 447: return kw_sys_memfd_secret(a);
	case 448: return kw_sys_process_mrelease(a, b);
	case 449: return kw_sys_futex_waitv(a, b, c, d, e);
	case 450: return kw_sys_set_mempolicy_home_node(a, b, c, d);
	case 451: return kw_sys_cachestat(a, b, c, d);
	case 452: return kw_sys_fchmodat2(a, b, c, d);
	case 453: return kw_sys_map_shadow_stack(a, b, c);
	case 454: return kw_sys_futex_wake(a, b, c, d);
	case 455: return kw_sys_futex_wait(a, b, c, d, e, f);
	case 456: return kw_sys_futex_requeue(a, b, c, d);
	case 457: return kw_sys_statmount(a, b, c, d);
	case 458: return kw_sys_listmount(a, b, c, d);
	case 459: return kw_sys_lsm_get_self_attr(a, b, c, d);
	case 460: return kw_sys_lsm_set_self_attr(a, b, c, d);
	case 461: return kw_sys_lsm_list_modules(a, b, c);
	case 462: return kw_sys_mseal(a, b, c);
	case 463: return kw_sys_setxattrat(a, b, c, d, e, f);
	case 464: return kw_sys_getxattrat(a, b, c, d, e, f);
	case 465: return kw_sys_listxattrat(a, b, c, d, e);
	case 466: return kw_sys_removexattrat(a, b, c, d);
	case 467: return kw_sys_open_tree_attr(a, b, c, d, e);
	case 468: return kw_sys_file_getattr(a, b, c, d, e);
	case 469: return kw_sys_file_setattr(a, b, c, d, e);
	case 470: return kw_sys_listns(a, b, c, d);
	case 471: return kw_sys_rseq_slice_yield();
	case 472: return kw_sys_fchroot(a, b);
	default: return kw_uk_syscall(n, a, b, c, d, e, f);
	}
}
#endif

static __attribute__((always_inline)) inline long __syscall0(long n)
{
#if defined(__OPTIMIZE__) && !defined(KW_UK_LEGACY_SYSCALL)
	if (__builtin_constant_p(n))
		return __kw_sys_const(n, 0, 0, 0, 0, 0, 0);
#endif
	return kw_uk_syscall(n, 0, 0, 0, 0, 0, 0);
}

static __attribute__((always_inline)) inline long __syscall1(long n, long a)
{
#if defined(__OPTIMIZE__) && !defined(KW_UK_LEGACY_SYSCALL)
	if (__builtin_constant_p(n))
		return __kw_sys_const(n, a, 0, 0, 0, 0, 0);
#endif
	return kw_uk_syscall(n, a, 0, 0, 0, 0, 0);
}

static __attribute__((always_inline)) inline long __syscall2(long n, long a, long b)
{
#if defined(__OPTIMIZE__) && !defined(KW_UK_LEGACY_SYSCALL)
	if (__builtin_constant_p(n))
		return __kw_sys_const(n, a, b, 0, 0, 0, 0);
#endif
	return kw_uk_syscall(n, a, b, 0, 0, 0, 0);
}

static __attribute__((always_inline)) inline long __syscall3(long n, long a, long b, long c)
{
#if defined(__OPTIMIZE__) && !defined(KW_UK_LEGACY_SYSCALL)
	if (__builtin_constant_p(n))
		return __kw_sys_const(n, a, b, c, 0, 0, 0);
#endif
	return kw_uk_syscall(n, a, b, c, 0, 0, 0);
}

static __attribute__((always_inline)) inline long __syscall4(long n, long a, long b, long c, long d)
{
#if defined(__OPTIMIZE__) && !defined(KW_UK_LEGACY_SYSCALL)
	if (__builtin_constant_p(n))
		return __kw_sys_const(n, a, b, c, d, 0, 0);
#endif
	return kw_uk_syscall(n, a, b, c, d, 0, 0);
}

static __attribute__((always_inline)) inline long __syscall5(long n, long a, long b, long c, long d, long e)
{
#if defined(__OPTIMIZE__) && !defined(KW_UK_LEGACY_SYSCALL)
	if (__builtin_constant_p(n))
		return __kw_sys_const(n, a, b, c, d, e, 0);
#endif
	return kw_uk_syscall(n, a, b, c, d, e, 0);
}

static __attribute__((always_inline)) inline long __syscall6(long n, long a, long b, long c, long d, long e, long f)
{
#if defined(__OPTIMIZE__) && !defined(KW_UK_LEGACY_SYSCALL)
	if (__builtin_constant_p(n))
		return __kw_sys_const(n, a, b, c, d, e, f);
#endif
	return kw_uk_syscall(n, a, b, c, d, e, f);
}

/* Direct cancellation-point dispatch: avoids routing read/write/openat/close/epoll_pwait
 * through out-of-line __syscall_cp -> kw_uk_syscall, while preserving pthread_cancel. */
#if defined(__OPTIMIZE__) && !defined(KW_UK_LEGACY_SYSCALL)
#define __KW_CP_CALL(n, expr) ({ \
	long __kw_r; \
	if (__builtin_expect(__kw_cp_pre_fn != 0, 0)) { \
		__kw_r = __kw_cp_pre_fn((n)); \
		if (!__kw_r) { \
			__kw_r = (expr); \
			if (__builtin_expect(__kw_r == -4L /* -EINTR */, 0)) \
				__kw_r = __kw_cp_post_fn((n), __kw_r); \
		} \
	} else { \
		__kw_r = (expr); \
	} \
	__kw_r; \
})
#define __KW_DIRECT_SYSCALL_CP 1
#endif

#define IPC_64 0

#endif /* _WASM64_SYSCALL_ARCH_H */
