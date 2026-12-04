// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Ramon Nogueira <ramon@echophase.com>
// GNOME Web (ARM): Debian's unmodified aarch64 epiphany-browser running under
// kwemu as a window on the page's Wayland desktop (wayland.ts), side by side
// with the native wasm64 port (epiphany-wasm.ts).
import type { TerminalApp } from "../types.ts";
import { GNOME_WEB_ICON } from "./epiphany-wasm.ts";

export default {
	id: "epiphany",
	title: "GNOME Web (ARM)",
	desc: "Unmodified Debian aarch64 GNOME Web (Epiphany / WebKitGTK), running under kwemu in a window on the page",
	icon: GNOME_WEB_ICON,
	colors: ["#3584e4", "#1a365d"],
	needs: { net: true, wayland: true },
	packages: { debian: ["epiphany-browser", "libegl1", "libegl-mesa0", "libgles2", "dbus-daemon"] },
	waylandIds: ["org.gnome.Epiphany"],
	commands: ["WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=1 dbus-run-session -- epiphany https://example.com/"],
} satisfies TerminalApp;
