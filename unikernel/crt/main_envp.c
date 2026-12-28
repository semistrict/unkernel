/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Archive-resolved adapter for C programs that define the 3-argument POSIX
 * `int main(int argc, char **argv, char **envp)` (e.g. GNU Bash). Clang's
 * WebAssembly backend emits that signature as `main` rather than
 * `__main_argc_argv` or `__main_void`. When neither is defined by user code,
 * crt0 -> main_void.o -> main_envp.o bridges cleanly to `main(argc, argv, envp)`.
 */

extern int __uk_argc;
extern char **__uk_argv;
extern char **__uk_envp;
extern int main(int argc, char **argv, char **envp);

int __main_void(void)
{
	return main(__uk_argc, __uk_argv, __uk_envp);
}
