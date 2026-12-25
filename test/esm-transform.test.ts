// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// The Node shim's ES module transform (js/core/node-shim/esm-transform.ts).
// Host-only: node --test test/esm-transform.test.ts

import assert from "node:assert/strict";
import { it } from "node:test";
import { hasStaticEsmSyntax, transformEsmSource } from "../js/core/node-shim/esm-transform.ts";

// An unbalanced brace or quote in a regex shifts the scanner's depth when it reads the regex as code.
for (const [name, body] of [
	["an if block", "if(a){b()}/[`{]/.test(c)&&d();"],
	["an else block", "if(a)b();else{b()}/[`{]/.test(c)&&d();"],
	["an arrow function's body", "const f=()=>{b()}\n/[`{]/.test(c)&&d();"],
	["a condition", "if(a)/[`{]/.test(c)&&d();"],
	["a loop's head", "for(const c of b)/[`{]/.test(c)&&d();"],
	["a try block", "try{b()}catch{}/[`{]/.test(c)&&d();"],
] as const) {
	it(`finds exports after a regex that follows ${name}`, () => {
		const src = `${body}export{a as b};`;
		assert.equal(hasStaticEsmSyntax(src), true);
		assert.doesNotMatch(transformEsmSource(src), /export\{/);
	});
}

it("divides after an object literal or a call", () => {
	const src = "const a={b:1}/2,c=f(1)/2,g=h.if(1)/2;const d=`${{e:1}/2}`;export{a as b};";
	assert.equal(hasStaticEsmSyntax(src), true);
	assert.doesNotMatch(transformEsmSource(src), /export\{/);
});
