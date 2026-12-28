// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
//
// Loop continues that make a later barrier non-uniform for WGSL. llama.cpp's
// mul_mat_vec_q2_k/q3_k/q6_k (calc_superblock with all_threads false) do,
// in a loop whose own condition is uniform:
//
//   loop { ...; workgroupBarrier(); if (i >= n) { continue; } REST; }
//
// where i depends on the invocation. Vulkan only needs every invocation of
// the workgroup to reach the barrier, which they do; WGSL's uniformity
// analysis treats everything after a non-uniform continue as non-uniform,
// the next iteration's barrier included, and Tint refuses the shader. In
// loops that may execute a control barrier (directly, in a nested
// statement or through a call), two exact rewrites:
//
//   if (c) { A; continue; } REST  ->  if (c) { A; continue; } else { REST }
//
// (A ends in a continue, so REST ran only when c was false; the mirror
// image too, with the continue in the else branch), and a continue in tail
// position of the loop body (nothing of the body runs after it: the jump is
// the fall-through into the continuing block) is dropped. The loop above
// becomes
//
//   loop { ...; workgroupBarrier(); if (i >= n) { } else { REST } }
//
// whose if falls through on both sides, so WGSL takes the code after it,
// and the next iteration, as uniform again. No statement is added,
// reordered or evaluated differently; only the continues that are
// fall-throughs go, so the WGSL computes what the SPIR-V does. Continues
// inside a switch, or under an if that more statements of the body follow,
// stay (the shader is then refused as before). The caller keeps the
// unchanged module when the result does not validate (an expression the
// continuing block uses moved into a branch).

use naga::{Block, Module, Statement};

pub fn uniform_loop_continues(module: &mut Module) -> bool {
	// Functions that may execute a control barrier, transitively: linear
	// reverse-call-graph propagation from direct barrier sites.
	let n = module.functions.len();
	let mut bar = vec![false; n];
	let mut callers: Vec<Vec<usize>> = vec![Vec::new(); n];
	let mut worklist: Vec<usize> = Vec::new();
	for (h, f) in module.functions.iter() {
		let idx = h.index();
		let mut direct = false;
		scan_block(&f.body, idx, &mut direct, &mut callers);
		if direct {
			bar[idx] = true;
			worklist.push(idx);
		}
	}
	while let Some(callee) = worklist.pop() {
		for &caller in &callers[callee] {
			if !bar[caller] {
				bar[caller] = true;
				worklist.push(caller);
			}
		}
	}
	let mut changed = false;
	for (_, f) in module.functions.iter_mut() {
		changed |= walk(&mut f.body, &bar).0;
	}
	for ep in module.entry_points.iter_mut() {
		changed |= walk(&mut ep.function.body, &bar).0;
	}
	changed
}

// Collect direct barrier sites and reverse call edges in a single pass.
fn scan_block(b: &Block, caller: usize, direct: &mut bool, callers: &mut [Vec<usize>]) {
	for s in b.iter() {
		match s {
			Statement::ControlBarrier(_) | Statement::WorkGroupUniformLoad { .. } => *direct = true,
			Statement::Call { function, .. } => callers[function.index()].push(caller),
			Statement::Block(x) => scan_block(x, caller, direct, callers),
			Statement::If { accept, reject, .. } => {
				scan_block(accept, caller, direct, callers);
				scan_block(reject, caller, direct, callers);
			}
			Statement::Switch { cases, .. } => {
				for c in cases {
					scan_block(&c.body, caller, direct, callers);
				}
			}
			Statement::Loop { body, continuing, .. } => {
				scan_block(body, caller, direct, callers);
				scan_block(continuing, caller, direct, callers);
			}
			_ => {}
		}
	}
}

// Every loop in the block, nested ones included. Returns (changed, has_barrier).
fn walk(b: &mut Block, bar: &[bool]) -> (bool, bool) {
	let mut changed = false;
	let mut any_bar = false;
	for s in b.iter_mut() {
		match s {
			Statement::ControlBarrier(_) | Statement::WorkGroupUniformLoad { .. } => any_bar = true,
			Statement::Call { function, .. } => any_bar |= bar[function.index()],
			Statement::Loop { body, continuing, .. } => {
				let (cb, bb) = walk(body, bar);
				let (cc, bc) = walk(continuing, bar);
				changed |= cb | cc;
				if bb || bc {
					changed |= restructure(body, true);
					any_bar = true;
				}
			}
			Statement::Block(x) => {
				let (c, bx) = walk(x, bar);
				changed |= c;
				any_bar |= bx;
			}
			Statement::If { accept, reject, .. } => {
				let (ca, ba) = walk(accept, bar);
				let (cr, br) = walk(reject, bar);
				changed |= ca | cr;
				any_bar |= ba | br;
			}
			Statement::Switch { cases, .. } => {
				for c in cases.iter_mut() {
					let (cc, bc) = walk(&mut c.body, bar);
					changed |= cc;
					any_bar |= bc;
				}
			}
			_ => {}
		}
	}
	(changed, any_bar)
}

fn ends_in_continue(b: &Block) -> bool {
	matches!(b.last(), Some(Statement::Continue))
}

// A block whose last statement jumps: what follows it is unreachable.
fn ends_in_jump(b: &Block) -> bool {
	matches!(b.last(), Some(Statement::Continue | Statement::Break | Statement::Return { .. } | Statement::Kill))
}

fn split_off(b: &mut Block, at: usize) -> Block {
	let mut head = Block::new();
	let mut tail = Block::new();
	for (i, (s, sp)) in std::mem::take(b).span_into_iter().enumerate() {
		if i < at {
			head.push(s, sp);
		} else {
			tail.push(s, sp);
		}
	}
	*b = head;
	tail
}

// A block of the loop body outside nested loops and switches (a continue
// there belongs to this loop); `tail`: nothing of the body runs after it.
fn restructure(b: &mut Block, tail: bool) -> bool {
	let mut changed = false;
	let mut i = 0;
	while i + 1 < b.len() {
		let target = match &b[i] {
			Statement::If { accept, reject, .. } if ends_in_continue(accept) && !ends_in_jump(reject) => Some(false),
			Statement::If { accept, reject, .. } if ends_in_continue(reject) && !ends_in_jump(accept) => Some(true),
			_ => None,
		};
		if let Some(into_accept) = target {
			let rest = split_off(b, i + 1);
			if let Statement::If { accept, reject, .. } = &mut b[i] {
				if into_accept { accept } else { reject }.extend_block(rest);
			}
			changed = true;
			break;
		}
		i += 1;
	}
	let n = b.len();
	for (j, s) in b.iter_mut().enumerate() {
		let t = tail && j + 1 == n;
		match s {
			Statement::If { accept, reject, .. } => {
				changed |= restructure(accept, t);
				changed |= restructure(reject, t);
			}
			Statement::Block(x) => changed |= restructure(x, t),
			_ => {}
		}
	}
	if tail && ends_in_continue(b) {
		b.cull(b.len() - 1..);
		changed = true;
	}
	changed
}

#[cfg(test)]
mod tests {
	use super::*;

	// #20494: long call chain (4,000 functions) completes in linear time.
	#[test]
	fn long_call_chain_linear() {
		use naga::{Barrier, Expression, Function, Literal, Span};
		let mut m = Module::default();
		let n = 4000usize;
		// Leaf function executes a control barrier.
		let mut leaf = Function::default();
		leaf.body.push(Statement::ControlBarrier(Barrier::WORK_GROUP), Span::UNDEFINED);
		let mut prev = m.functions.append(leaf, Span::UNDEFINED);
		// Build a 4,000-deep call chain in reverse so each function calls the next.
		for _ in 1..n {
			let mut f = Function::default();
			f.body.push(Statement::Call { function: prev, arguments: vec![], result: None }, Span::UNDEFINED);
			prev = m.functions.append(f, Span::UNDEFINED);
		}
		// Put a loop with a continue after a call to the head of the chain.
		let mut caller = Function::default();
		let cond = caller.expressions.append(Expression::Literal(Literal::Bool(true)), Span::UNDEFINED);
		let mut lp = Block::new();
		lp.push(Statement::Call { function: prev, arguments: vec![], result: None }, Span::UNDEFINED);
		lp.push(
			Statement::If { condition: cond, accept: Block::from_vec(vec![Statement::Continue]), reject: Block::new() },
			Span::UNDEFINED,
		);
		lp.push(Statement::Break, Span::UNDEFINED);
		caller.body.push(Statement::Loop { body: lp, continuing: Block::new(), break_if: None }, Span::UNDEFINED);
		m.functions.append(caller, Span::UNDEFINED);

		assert!(uniform_loop_continues(&mut m));
	}
}
