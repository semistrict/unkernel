/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Archive-resolved adapter for C programs that define `int main(void)`:
 * Clang's WebAssembly backend compiles `int main(void)` to `__main_void`
 * and `int main(int, char **)` to `__main_argc_argv`. Placed in libc.a so
 * it is pulled in only when the user program does not define `__main_argc_argv`.
 */

extern int __main_void(void);

int __main_argc_argv(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return __main_void();
}
