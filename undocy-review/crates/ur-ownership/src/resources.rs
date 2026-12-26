//! Python unclosed resource-leak (`RES-001`) must-close control-flow analyzer.
//!
//! Lowers each function's flat [`UirOp`] stream into a flat arena of structured
//! blocks (`Vec<BlockNode>`) and executes an iterative forward may-open dataflow
//! pass (dual to must-close intersection across branches via De Morgan's law).
//! No recursive function calls are used, so deeply nested input cannot overflow
//! the call stack.

use std::collections::{BTreeMap, BTreeSet};

use ur_core::types::{Finding, Language, Pillar, Severity, Span};
use ur_core::uir::{ScopeKind, UirFunction, UirOp};

use crate::{is_nested_item_scope, make_fingerprint};

/// Rule identifier for unclosed Python resources.
pub(crate) const RULE_RESOURCE_LEAK: &str = "RES-001";

/// Child element within a flat arena [`BlockNode`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum StmtItem {
    Op(usize),
    Block(usize),
}

/// Structured scope node stored contiguously inside a flat `Vec<BlockNode>`.
#[derive(Clone, Debug)]
struct BlockNode {
    kind: ScopeKind,
    children: Vec<StmtItem>,
}

/// Unscoped resource acquisition tracked by the must-close analyzer.
#[derive(Clone, Debug)]
struct ResourceEntry {
    target: String,
    kind: String,
    var: Option<String>,
    span: Span,
}

/// First observed leak path for a tracked [`ResourceEntry`].
#[derive(Clone, Debug)]
struct LeakRecord {
    reason: String,
    exit_line: u32,
}

/// Explicit continuation frame driving iterative control-flow evaluation.
enum EvalFrame {
    /// Evaluates `children[idx..]` of `block_id` sequentially.
    Seq {
        block_id: usize,
        idx: usize,
        state: Option<BTreeSet<usize>>,
    },
    /// Collects exits across an `if` / `elif`* / `else`? chain.
    IfChain {
        parent_block: usize,
        resume_idx: usize,
        entry_state: BTreeSet<usize>,
        remaining_branches: Vec<usize>,
        has_else: bool,
        narrow_guard_var: Option<String>,
        is_first_branch_done: bool,
        merged: Option<BTreeSet<usize>>,
    },
    /// Coordinates `try` / `except`* / `else`? / `finally`? evaluation.
    TryChain {
        parent_block: usize,
        resume_idx: usize,
        phase: TryPhase,
        entry_state: BTreeSet<usize>,
        try_exit: Option<BTreeSet<usize>>,
        except_entry: BTreeSet<usize>,
        remaining_excepts: Vec<usize>,
        else_block: Option<usize>,
        finally_block: Option<usize>,
        pushed_finally_shield: bool,
        merged: Option<BTreeSet<usize>>,
    },
    /// Merges zero-iteration path (`entry_state`) with loop body exit.
    LoopExit {
        parent_block: usize,
        resume_idx: usize,
        entry_state: BTreeSet<usize>,
    },
    /// Collects exits across `match` `case` arms plus implicit fallthrough.
    MatchChain {
        parent_block: usize,
        resume_idx: usize,
        entry_state: BTreeSet<usize>,
        remaining_arms: Vec<usize>,
        merged: Option<BTreeSet<usize>>,
    },
    /// Resumes `parent_block` after a standalone wrapper block (`with`, `block`, etc.).
    ResumeParent {
        parent_block: usize,
        resume_idx: usize,
    },
    /// Restores `finally_depth` after finishing evaluation of a `Finally` body.
    PopFinallyDepth,
    /// Discards the `Finally` body's exit state when all preceding `try`/`except`/`else` paths
    /// already returned or raised, preserving `None` for the enclosing sequence.
    ForceExitNone {
        parent_block: usize,
        resume_idx: usize,
    },
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum TryPhase {
    Try,
    Except,
    Else,
    Finally,
}

/// Analyzes one Python function for unclosed unscoped resources (`RES-001`).
pub(crate) fn analyze_python_resource_leaks(func: &UirFunction, ops: &[UirOp]) -> Vec<Finding> {
    if func.language != Language::Python || ops.is_empty() {
        return Vec::new();
    }

    let nodes = build_block_arena(ops);
    let mut state = AnalyzerState::new(&nodes, ops);
    let root_exit = state.run(0);

    if let Some(remaining) = root_exit {
        for rid in remaining {
            state.record_leak(
                rid,
                "reaches function exit without close",
                func.span.end_line,
            );
        }
    }

    state.into_findings(func)
}

/// Builds a flat arena of structured scope blocks from a function's [`UirOp`] slice.
fn build_block_arena(ops: &[UirOp]) -> Vec<BlockNode> {
    let mut nodes = vec![BlockNode {
        kind: ScopeKind::Function,
        children: Vec::new(),
    }];
    let mut stack: Vec<(usize, ScopeKind, u32)> = vec![(0, ScopeKind::Function, 0)];
    let mut start_idx = 0usize;

    if let Some(UirOp::ScopeEnter {
        kind: ScopeKind::Function,
        depth,
        ..
    }) = ops.first()
    {
        stack[0].2 = *depth;
        start_idx = 1;
    }

    for (idx, op) in ops.iter().enumerate().skip(start_idx) {
        match op {
            UirOp::ScopeEnter { kind, depth, .. } => {
                let parent_id = stack.last().map_or(0, |top| top.0);
                let node_id = nodes.len();
                nodes.push(BlockNode {
                    kind: *kind,
                    children: Vec::new(),
                });
                nodes[parent_id].children.push(StmtItem::Block(node_id));
                stack.push((node_id, *kind, *depth));
            }
            UirOp::ScopeExit { kind, depth, .. } => {
                if stack.len() <= 1 {
                    continue;
                }
                let match_pos = stack[1..]
                    .iter()
                    .rposition(|&(_, k, d)| k == *kind && d == *depth)
                    .or_else(|| stack[1..].iter().rposition(|&(_, k, _)| k == *kind))
                    .map(|offset| offset + 1);
                if let Some(pos) = match_pos {
                    stack.truncate(pos);
                }
            }
            _ => {
                let parent_id = stack.last().map_or(0, |top| top.0);
                nodes[parent_id].children.push(StmtItem::Op(idx));
            }
        }
    }

    nodes
}

struct AnalyzerState<'a> {
    nodes: &'a [BlockNode],
    ops: &'a [UirOp],
    resources: Vec<ResourceEntry>,
    leaks: BTreeMap<usize, LeakRecord>,
    /// Stack of variable names guaranteed to be closed by enclosing sibling `finally` blocks.
    finally_shields: Vec<BTreeSet<String>>,
    /// Depth inside active `finally` bodies, enabling null-guard narrowing on `if f is not None:`.
    finally_depth: usize,
    /// Per-enclosing-`try` union of may-open resource IDs observed at potentially raising ops.
    try_except_entries: Vec<BTreeSet<usize>>,
}

impl<'a> AnalyzerState<'a> {
    fn new(nodes: &'a [BlockNode], ops: &'a [UirOp]) -> Self {
        Self {
            nodes,
            ops,
            resources: Vec::new(),
            leaks: BTreeMap::new(),
            finally_shields: Vec::new(),
            finally_depth: 0,
            try_except_entries: Vec::new(),
        }
    }

    fn is_shielded(&self, rid: usize) -> bool {
        let Some(var) = self.resources[rid].var.as_deref() else {
            return false;
        };
        self.finally_shields.iter().any(|set| set.contains(var))
    }

    fn record_leak(&mut self, rid: usize, reason: &str, exit_line: u32) {
        self.leaks.entry(rid).or_insert_with(|| LeakRecord {
            reason: reason.to_string(),
            exit_line,
        });
    }

    fn record_try_may_open(&mut self, state: &BTreeSet<usize>) {
        if state.is_empty() {
            return;
        }
        if let Some(top) = self.try_except_entries.last_mut() {
            for &rid in state {
                top.insert(rid);
            }
        }
    }

    fn matches_release(entry: &ResourceEntry, release_target: &str) -> bool {
        match entry.var.as_deref() {
            Some(var) => var == release_target,
            None => entry.target == release_target,
        }
    }

    fn run(&mut self, root_block: usize) -> Option<BTreeSet<usize>> {
        let mut stack: Vec<EvalFrame> = vec![EvalFrame::Seq {
            block_id: root_block,
            idx: 0,
            state: Some(BTreeSet::new()),
        }];
        let mut last_result: Option<BTreeSet<usize>> = Some(BTreeSet::new());

        while let Some(frame) = stack.pop() {
            match frame {
                EvalFrame::PopFinallyDepth => {
                    self.finally_depth = self.finally_depth.saturating_sub(1);
                }
                EvalFrame::ForceExitNone {
                    parent_block,
                    resume_idx,
                } => {
                    last_result = None;
                    stack.push(EvalFrame::Seq {
                        block_id: parent_block,
                        idx: resume_idx,
                        state: None,
                    });
                }
                EvalFrame::ResumeParent {
                    parent_block,
                    resume_idx,
                } => {
                    stack.push(EvalFrame::Seq {
                        block_id: parent_block,
                        idx: resume_idx,
                        state: last_result.take(),
                    });
                }
                EvalFrame::LoopExit {
                    parent_block,
                    resume_idx,
                    entry_state,
                } => {
                    let mut merged = entry_state;
                    if let Some(body_exit) = last_result.take() {
                        merged.extend(body_exit);
                    }
                    stack.push(EvalFrame::Seq {
                        block_id: parent_block,
                        idx: resume_idx,
                        state: Some(merged),
                    });
                }
                EvalFrame::IfChain {
                    parent_block,
                    resume_idx,
                    entry_state,
                    mut remaining_branches,
                    has_else,
                    narrow_guard_var,
                    is_first_branch_done,
                    mut merged,
                } => {
                    let branch_exit = last_result.take();
                    merge_exit(&mut merged, branch_exit);

                    if let Some(next_branch) = remaining_branches.pop() {
                        let next_entry =
                            if is_first_branch_done && let Some(ref guard_var) = narrow_guard_var {
                                remove_matching_var(&self.resources, &entry_state, guard_var)
                            } else {
                                entry_state.clone()
                            };
                        stack.push(EvalFrame::IfChain {
                            parent_block,
                            resume_idx,
                            entry_state,
                            remaining_branches,
                            has_else,
                            narrow_guard_var,
                            is_first_branch_done: true,
                            merged,
                        });
                        stack.push(EvalFrame::Seq {
                            block_id: next_branch,
                            idx: 0,
                            state: Some(next_entry),
                        });
                    } else {
                        if !has_else {
                            let fallthrough = if let Some(ref guard_var) = narrow_guard_var {
                                remove_matching_var(&self.resources, &entry_state, guard_var)
                            } else {
                                entry_state
                            };
                            merge_exit(&mut merged, Some(fallthrough));
                        }
                        stack.push(EvalFrame::Seq {
                            block_id: parent_block,
                            idx: resume_idx,
                            state: merged,
                        });
                    }
                }
                EvalFrame::MatchChain {
                    parent_block,
                    resume_idx,
                    entry_state,
                    mut remaining_arms,
                    mut merged,
                } => {
                    merge_exit(&mut merged, last_result.take());
                    if let Some(next_arm) = remaining_arms.pop() {
                        let next_entry = entry_state.clone();
                        stack.push(EvalFrame::MatchChain {
                            parent_block,
                            resume_idx,
                            entry_state,
                            remaining_arms,
                            merged,
                        });
                        stack.push(EvalFrame::Seq {
                            block_id: next_arm,
                            idx: 0,
                            state: Some(next_entry),
                        });
                    } else {
                        // Without wildcard exhaustiveness metadata, retain implicit fallthrough.
                        merge_exit(&mut merged, Some(entry_state));
                        stack.push(EvalFrame::Seq {
                            block_id: parent_block,
                            idx: resume_idx,
                            state: merged,
                        });
                    }
                }
                EvalFrame::TryChain {
                    parent_block,
                    resume_idx,
                    phase,
                    entry_state,
                    mut try_exit,
                    mut except_entry,
                    mut remaining_excepts,
                    else_block,
                    finally_block,
                    mut pushed_finally_shield,
                    mut merged,
                } => {
                    let child_exit = last_result.take();
                    match phase {
                        TryPhase::Try => {
                            try_exit = child_exit;
                            if let Some(popped_try_open) = self.try_except_entries.pop() {
                                except_entry = popped_try_open;
                                // Propagate unclosed handles upward to any outer enclosing `try`
                                // unless shielded by this `try`'s own `finally`.
                                if !self.try_except_entries.is_empty() {
                                    let unshielded: Vec<usize> = except_entry
                                        .iter()
                                        .copied()
                                        .filter(|&rid| !self.is_shielded(rid))
                                        .collect();
                                    if let Some(outer_open) = self.try_except_entries.last_mut() {
                                        outer_open.extend(unshielded);
                                    }
                                }
                            } else {
                                except_entry = entry_state.clone();
                            }

                            if let Some(exc_block) = remaining_excepts.pop() {
                                let exc_state = except_entry.clone();
                                stack.push(EvalFrame::TryChain {
                                    parent_block,
                                    resume_idx,
                                    phase: TryPhase::Except,
                                    entry_state,
                                    try_exit,
                                    except_entry,
                                    remaining_excepts,
                                    else_block,
                                    finally_block,
                                    pushed_finally_shield,
                                    merged,
                                });
                                stack.push(EvalFrame::Seq {
                                    block_id: exc_block,
                                    idx: 0,
                                    state: Some(exc_state),
                                });
                            } else {
                                self.advance_try_after_excepts(
                                    &mut stack,
                                    parent_block,
                                    resume_idx,
                                    entry_state,
                                    try_exit,
                                    except_entry,
                                    else_block,
                                    finally_block,
                                    &mut pushed_finally_shield,
                                    merged,
                                );
                            }
                        }
                        TryPhase::Except => {
                            merge_exit(&mut merged, child_exit);
                            if let Some(exc_block) = remaining_excepts.pop() {
                                let exc_state = except_entry.clone();
                                stack.push(EvalFrame::TryChain {
                                    parent_block,
                                    resume_idx,
                                    phase: TryPhase::Except,
                                    entry_state,
                                    try_exit,
                                    except_entry,
                                    remaining_excepts,
                                    else_block,
                                    finally_block,
                                    pushed_finally_shield,
                                    merged,
                                });
                                stack.push(EvalFrame::Seq {
                                    block_id: exc_block,
                                    idx: 0,
                                    state: Some(exc_state),
                                });
                            } else {
                                self.advance_try_after_excepts(
                                    &mut stack,
                                    parent_block,
                                    resume_idx,
                                    entry_state,
                                    try_exit,
                                    except_entry,
                                    else_block,
                                    finally_block,
                                    &mut pushed_finally_shield,
                                    merged,
                                );
                            }
                        }
                        TryPhase::Else => {
                            merge_exit(&mut merged, child_exit);
                            if pushed_finally_shield {
                                self.finally_shields.pop();
                                pushed_finally_shield = false;
                            }
                            self.launch_finally_or_resume(
                                &mut stack,
                                parent_block,
                                resume_idx,
                                finally_block,
                                merged,
                                pushed_finally_shield,
                            );
                        }
                        TryPhase::Finally => {
                            stack.push(EvalFrame::Seq {
                                block_id: parent_block,
                                idx: resume_idx,
                                state: child_exit,
                            });
                        }
                    }
                }
                EvalFrame::Seq {
                    block_id,
                    mut idx,
                    mut state,
                } => {
                    let children = &self.nodes[block_id].children;
                    let mut suspended = false;

                    while let Some(open_set) = state.take() {
                        if idx >= children.len() {
                            state = Some(open_set);
                            break;
                        }
                        let item = children[idx];
                        match item {
                            StmtItem::Op(op_idx) => {
                                idx += 1;
                                state = self.step_op(op_idx, open_set);
                            }
                            StmtItem::Block(child_id) => {
                                let child_kind = self.nodes[child_id].kind;
                                if is_nested_item_scope(child_kind) {
                                    idx += 1;
                                    state = Some(open_set);
                                    continue;
                                }

                                suspended = true;
                                match child_kind {
                                    ScopeKind::If => {
                                        let (branches, has_else, chain_end) =
                                            collect_if_chain(self.nodes, self.ops, children, idx);
                                        let narrow_guard_var = (self.finally_depth > 0)
                                            .then(|| {
                                                find_finally_guard_var(
                                                    self.nodes,
                                                    self.ops,
                                                    child_id,
                                                    &open_set,
                                                    &self.resources,
                                                )
                                            })
                                            .flatten();
                                        let mut remaining: Vec<usize> =
                                            branches.into_iter().rev().collect();
                                        if let Some(first_branch) = remaining.pop() {
                                            let first_entry = open_set.clone();
                                            stack.push(EvalFrame::IfChain {
                                                parent_block: block_id,
                                                resume_idx: chain_end,
                                                entry_state: open_set,
                                                remaining_branches: remaining,
                                                has_else,
                                                narrow_guard_var,
                                                is_first_branch_done: false,
                                                merged: None,
                                            });
                                            stack.push(EvalFrame::Seq {
                                                block_id: first_branch,
                                                idx: 0,
                                                state: Some(first_entry),
                                            });
                                        } else {
                                            suspended = false;
                                            idx = chain_end;
                                            state = Some(open_set);
                                        }
                                    }
                                    ScopeKind::Try => {
                                        let (excepts, else_block, finally_block, chain_end) =
                                            collect_try_chain(self.nodes, children, idx);
                                        let pushed_shield = if let Some(fid) = finally_block {
                                            let closed =
                                                collect_finally_closed(self.nodes, self.ops, fid);
                                            self.finally_shields.push(closed);
                                            true
                                        } else {
                                            false
                                        };
                                        self.try_except_entries.push(BTreeSet::new());
                                        let try_entry = open_set.clone();
                                        stack.push(EvalFrame::TryChain {
                                            parent_block: block_id,
                                            resume_idx: chain_end,
                                            phase: TryPhase::Try,
                                            entry_state: open_set,
                                            try_exit: None,
                                            except_entry: BTreeSet::new(),
                                            remaining_excepts: excepts.into_iter().rev().collect(),
                                            else_block,
                                            finally_block,
                                            pushed_finally_shield: pushed_shield,
                                            merged: None,
                                        });
                                        stack.push(EvalFrame::Seq {
                                            block_id: child_id,
                                            idx: 0,
                                            state: Some(try_entry),
                                        });
                                    }
                                    ScopeKind::Loop => {
                                        let body_entry = open_set.clone();
                                        stack.push(EvalFrame::LoopExit {
                                            parent_block: block_id,
                                            resume_idx: idx + 1,
                                            entry_state: open_set,
                                        });
                                        stack.push(EvalFrame::Seq {
                                            block_id: child_id,
                                            idx: 0,
                                            state: Some(body_entry),
                                        });
                                    }
                                    ScopeKind::Match => {
                                        let mut arm_blocks = Vec::new();
                                        let mut match_entry = Some(open_set);
                                        for &m_item in &self.nodes[child_id].children {
                                            match m_item {
                                                StmtItem::Op(op_idx) => {
                                                    if let Some(cur) = match_entry.take() {
                                                        match_entry = self.step_op(op_idx, cur);
                                                        if match_entry.is_none() {
                                                            break;
                                                        }
                                                    }
                                                }
                                                StmtItem::Block(arm_id) => {
                                                    arm_blocks.push(arm_id);
                                                }
                                            }
                                        }
                                        let Some(match_entry) = match_entry else {
                                            suspended = false;
                                            state = None;
                                            break;
                                        };
                                        let mut remaining: Vec<usize> =
                                            arm_blocks.into_iter().rev().collect();
                                        if let Some(first_arm) = remaining.pop() {
                                            let first_entry = match_entry.clone();
                                            stack.push(EvalFrame::MatchChain {
                                                parent_block: block_id,
                                                resume_idx: idx + 1,
                                                entry_state: match_entry,
                                                remaining_arms: remaining,
                                                merged: None,
                                            });
                                            stack.push(EvalFrame::Seq {
                                                block_id: first_arm,
                                                idx: 0,
                                                state: Some(first_entry),
                                            });
                                        } else {
                                            suspended = false;
                                            idx += 1;
                                            state = Some(match_entry);
                                        }
                                    }
                                    ScopeKind::Block
                                    | ScopeKind::With
                                    | ScopeKind::Unsafe
                                    | ScopeKind::Closure
                                    | ScopeKind::Else
                                    | ScopeKind::Except
                                    | ScopeKind::Finally
                                    | ScopeKind::Module
                                    | ScopeKind::Function
                                    | ScopeKind::Class
                                    | ScopeKind::Struct
                                    | ScopeKind::Impl
                                    | ScopeKind::Trait => {
                                        stack.push(EvalFrame::ResumeParent {
                                            parent_block: block_id,
                                            resume_idx: idx + 1,
                                        });
                                        stack.push(EvalFrame::Seq {
                                            block_id: child_id,
                                            idx: 0,
                                            state: Some(open_set),
                                        });
                                    }
                                }
                                if suspended {
                                    break;
                                }
                            }
                        }
                    }

                    if !suspended {
                        last_result = state;
                    }
                }
            }
        }

        last_result
    }

    #[allow(clippy::too_many_arguments)]
    fn advance_try_after_excepts(
        &mut self,
        stack: &mut Vec<EvalFrame>,
        parent_block: usize,
        resume_idx: usize,
        entry_state: BTreeSet<usize>,
        try_exit: Option<BTreeSet<usize>>,
        except_entry: BTreeSet<usize>,
        else_block: Option<usize>,
        finally_block: Option<usize>,
        pushed_finally_shield: &mut bool,
        mut merged: Option<BTreeSet<usize>>,
    ) {
        if let Some(eb) = else_block
            && let Some(te) = try_exit
        {
            stack.push(EvalFrame::TryChain {
                parent_block,
                resume_idx,
                phase: TryPhase::Else,
                entry_state,
                try_exit: None,
                except_entry,
                remaining_excepts: Vec::new(),
                else_block: None,
                finally_block,
                pushed_finally_shield: *pushed_finally_shield,
                merged,
            });
            stack.push(EvalFrame::Seq {
                block_id: eb,
                idx: 0,
                state: Some(te),
            });
            return;
        }

        merge_exit(&mut merged, try_exit);
        if *pushed_finally_shield {
            self.finally_shields.pop();
            *pushed_finally_shield = false;
        }
        self.launch_finally_or_resume(
            stack,
            parent_block,
            resume_idx,
            finally_block,
            merged,
            *pushed_finally_shield,
        );
    }

    fn launch_finally_or_resume(
        &mut self,
        stack: &mut Vec<EvalFrame>,
        parent_block: usize,
        resume_idx: usize,
        finally_block: Option<usize>,
        merged: Option<BTreeSet<usize>>,
        pushed_finally_shield: bool,
    ) {
        if let Some(fid) = finally_block {
            self.finally_depth += 1;
            if let Some(fallthrough) = merged {
                stack.push(EvalFrame::TryChain {
                    parent_block,
                    resume_idx,
                    phase: TryPhase::Finally,
                    entry_state: BTreeSet::new(),
                    try_exit: None,
                    except_entry: BTreeSet::new(),
                    remaining_excepts: Vec::new(),
                    else_block: None,
                    finally_block: None,
                    pushed_finally_shield,
                    merged: None,
                });
                stack.push(EvalFrame::PopFinallyDepth);
                stack.push(EvalFrame::Seq {
                    block_id: fid,
                    idx: 0,
                    state: Some(fallthrough),
                });
            } else {
                // Every path in `try`/`except`/`else` returned or raised, so check `finally`
                // with an empty entry state to detect newly opened leaks inside `finally` itself
                // without duplicating outer handles, while keeping the enclosing exit unreachable.
                stack.push(EvalFrame::ForceExitNone {
                    parent_block,
                    resume_idx,
                });
                stack.push(EvalFrame::PopFinallyDepth);
                stack.push(EvalFrame::Seq {
                    block_id: fid,
                    idx: 0,
                    state: Some(BTreeSet::new()),
                });
            }
        } else {
            stack.push(EvalFrame::Seq {
                block_id: parent_block,
                idx: resume_idx,
                state: merged,
            });
        }
    }

    fn step_op(&mut self, op_idx: usize, mut open_set: BTreeSet<usize>) -> Option<BTreeSet<usize>> {
        let op = &self.ops[op_idx];
        match op {
            UirOp::ResourceAcquire {
                target,
                kind,
                var,
                scoped,
                span,
            } => {
                // Context-managed resources (`with ...`) are closed on exit, and lock acquires
                // are released via `LockRelease` rather than `.close()`.
                if *scoped || kind.eq_ignore_ascii_case("lock") {
                    return Some(open_set);
                }
                let norm_target = target.trim();
                let norm_kind = kind.trim();
                let norm_var = var
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);

                if let Some(ref v) = norm_var {
                    let overwritten: Vec<usize> = open_set
                        .iter()
                        .copied()
                        .filter(|&rid| self.resources[rid].var.as_deref() == Some(v.as_str()))
                        .collect();
                    for old_rid in overwritten {
                        open_set.remove(&old_rid);
                        self.record_leak(old_rid, "overwritten before close", span.start_line);
                    }
                }

                let rid = self.resources.len();
                self.resources.push(ResourceEntry {
                    target: norm_target.to_string(),
                    kind: norm_kind.to_string(),
                    var: norm_var,
                    span: span.clone(),
                });
                open_set.insert(rid);
                self.record_try_may_open(&open_set);
                Some(open_set)
            }
            UirOp::ResourceRelease { target, .. } => {
                let norm = target.trim();
                if !norm.is_empty() {
                    open_set.retain(|&rid| !Self::matches_release(&self.resources[rid], norm));
                }
                Some(open_set)
            }
            UirOp::Return { span, .. } => {
                for &rid in &open_set {
                    if !self.is_shielded(rid) {
                        self.record_leak(rid, "early return", span.start_line);
                    }
                }
                None
            }
            UirOp::Raise { span, .. } => {
                for &rid in &open_set {
                    if !self.is_shielded(rid) {
                        self.record_leak(rid, "exception raise", span.start_line);
                    }
                }
                None
            }
            UirOp::Suppression { .. } | UirOp::StringLit { .. } => Some(open_set),
            _ => {
                self.record_try_may_open(&open_set);
                Some(open_set)
            }
        }
    }

    fn into_findings(self, func: &UirFunction) -> Vec<Finding> {
        let mut findings = Vec::with_capacity(self.leaks.len());

        for (rid, leak) in self.leaks {
            let entry = &self.resources[rid];
            let display_var = entry.var.as_deref().unwrap_or(&entry.target);
            let line_str = entry.span.start_line.to_string();
            let fingerprint = make_fingerprint(
                RULE_RESOURCE_LEAK,
                &[
                    &entry.span.file,
                    &line_str,
                    &func.qualified_name,
                    display_var,
                    &entry.kind,
                ],
            );

            let kind_clause = if entry.target != entry.kind && !entry.target.is_empty() {
                format!("kind `{}`, acquired via `{}`", entry.kind, entry.target)
            } else {
                format!("kind `{}`", entry.kind)
            };

            let label = match &entry.var {
                Some(var) => format!("Resource `{var}` ({kind_clause})"),
                None => format!("Unnamed resource ({kind_clause})"),
            };

            let snippet = match &entry.var {
                Some(var) => format!("{var} = {}(...) [unclosed]", entry.target),
                None => format!("{}(...) [unclosed]", entry.target),
            };

            findings.push(Finding {
                fingerprint,
                rule_id: RULE_RESOURCE_LEAK.to_string(),
                pillar: Pillar::Correctness,
                severity: Severity::High,
                title: "Python resource may leak without close".to_string(),
                message: format!(
                    "{label} in `{}` may leak without calling `.close()` ({} at line {}).",
                    func.qualified_name, leak.reason, leak.exit_line
                ),
                span: entry.span.clone(),
                symbol: Some(func.qualified_name.clone()),
                snippet,
                taint_trace: None,
                tags: vec![
                    "resource-leak".to_string(),
                    "correctness".to_string(),
                    "python".to_string(),
                ],
                remediation: Some(
                    "Wrap the resource in a `with` context manager, or close it unconditionally inside a `finally:` block."
                        .to_string(),
                ),
            });
        }

        findings
    }
}

fn merge_exit(target: &mut Option<BTreeSet<usize>>, branch: Option<BTreeSet<usize>>) {
    let Some(b) = branch else {
        return;
    };
    match target {
        Some(existing) => existing.extend(b),
        None => *target = Some(b),
    }
}

fn remove_matching_var(
    resources: &[ResourceEntry],
    state: &BTreeSet<usize>,
    var: &str,
) -> BTreeSet<usize> {
    state
        .iter()
        .copied()
        .filter(|&rid| resources[rid].var.as_deref() != Some(var))
        .collect()
}

/// Groups a contiguous `if` / `elif`* / `else`? sequence starting at `start`.
fn collect_if_chain(
    nodes: &[BlockNode],
    ops: &[UirOp],
    children: &[StmtItem],
    start: usize,
) -> (Vec<usize>, bool, usize) {
    let mut branches = Vec::new();
    let mut has_else = false;
    let mut idx = start;

    if let Some(StmtItem::Block(first_id)) = children.get(idx) {
        branches.push(*first_id);
        idx += 1;
    }

    while let Some(StmtItem::Block(next_id)) = children.get(idx) {
        match nodes[*next_id].kind {
            ScopeKind::If => {
                if first_branch_kind(nodes, ops, *next_id) == Some("elif") {
                    branches.push(*next_id);
                    idx += 1;
                } else {
                    break;
                }
            }
            ScopeKind::Else => {
                branches.push(*next_id);
                has_else = true;
                idx += 1;
                break;
            }
            _ => break,
        }
    }

    (branches, has_else, idx)
}

/// Groups a contiguous `try` / `except`* / `else`? / `finally`? sequence starting at `start`.
fn collect_try_chain(
    nodes: &[BlockNode],
    children: &[StmtItem],
    start: usize,
) -> (Vec<usize>, Option<usize>, Option<usize>, usize) {
    let mut excepts = Vec::new();
    let mut else_block = None;
    let mut finally_block = None;
    let mut idx = start + 1;

    while let Some(StmtItem::Block(next_id)) = children.get(idx) {
        match nodes[*next_id].kind {
            ScopeKind::Except if else_block.is_none() && finally_block.is_none() => {
                excepts.push(*next_id);
                idx += 1;
            }
            ScopeKind::Else if else_block.is_none() && finally_block.is_none() => {
                else_block = Some(*next_id);
                idx += 1;
            }
            ScopeKind::Finally if finally_block.is_none() => {
                finally_block = Some(*next_id);
                idx += 1;
                break;
            }
            _ => break,
        }
    }

    (excepts, else_block, finally_block, idx)
}

fn first_branch_kind<'a>(
    nodes: &[BlockNode],
    ops: &'a [UirOp],
    block_id: usize,
) -> Option<&'a str> {
    nodes[block_id].children.iter().find_map(|item| match item {
        StmtItem::Op(op_idx) => match &ops[*op_idx] {
            UirOp::BranchCond { kind, .. } => Some(kind.as_str()),
            _ => None,
        },
        StmtItem::Block(_) => None,
    })
}

fn first_branch_cond<'a>(
    nodes: &[BlockNode],
    ops: &'a [UirOp],
    block_id: usize,
) -> Option<&'a str> {
    nodes[block_id].children.iter().find_map(|item| match item {
        StmtItem::Op(op_idx) => match &ops[*op_idx] {
            UirOp::BranchCond { cond, .. } => Some(cond.as_str()),
            _ => None,
        },
        StmtItem::Block(_) => None,
    })
}

/// Checks whether a Python condition guarantees `var` is non-`None` / truthy.
fn is_guard_for_var(cond: &str, var: &str) -> bool {
    let trimmed = strip_outer_parens(cond.trim());
    let parts: Vec<&str> = trimmed.split_ascii_whitespace().collect();
    if parts.as_slice() == [var]
        || parts.as_slice() == [var, "is", "not", "None"]
        || parts.as_slice() == ["not", var, "is", "None"]
        || parts.as_slice() == [var, "!=", "None"]
        || parts.as_slice() == ["None", "!=", var]
    {
        return true;
    }
    let compact: String = trimmed
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    compact == format!("{var}!=None") || compact == format!("None!={var}")
}

fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        if !(s.starts_with('(') && s.ends_with(')')) {
            return s;
        }
        let mut depth = 0usize;
        let mut wraps_all = true;
        for (i, ch) in s.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && i < s.len() - 1 {
                        wraps_all = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if wraps_all && depth == 0 {
            s = s[1..s.len() - 1].trim();
        } else {
            return s;
        }
    }
}

/// Returns the open resource variable guarded by an `if f is not None:` / `if f:` branch
/// inside a `finally` block so the implicit false branch does not retain `f` as open.
fn find_finally_guard_var(
    nodes: &[BlockNode],
    ops: &[UirOp],
    if_block_id: usize,
    open_set: &BTreeSet<usize>,
    resources: &[ResourceEntry],
) -> Option<String> {
    let cond = first_branch_cond(nodes, ops, if_block_id)?;
    let mut matched: Option<String> = None;
    for &rid in open_set {
        let Some(var) = resources[rid].var.as_deref() else {
            continue;
        };
        if is_guard_for_var(cond, var) {
            match &matched {
                None => matched = Some(var.to_string()),
                Some(prev) if prev == var => {}
                Some(_) => return None,
            }
        }
    }
    matched
}

/// Iteratively computes variable names guaranteed to be closed by a `finally:` block.
fn collect_finally_closed(
    nodes: &[BlockNode],
    ops: &[UirOp],
    root_block: usize,
) -> BTreeSet<String> {
    enum CollectFrame {
        Scan {
            block_id: usize,
            idx: usize,
            closed: BTreeSet<String>,
        },
        IfBranch {
            parent_block: usize,
            resume_idx: usize,
            base_closed: BTreeSet<String>,
            remaining: Vec<usize>,
            has_else: bool,
            guard_cond: Option<String>,
            accum_intersection: Option<BTreeSet<String>>,
            is_single_guarded_if: bool,
        },
        TryBlock {
            parent_block: usize,
            resume_idx: usize,
            base_closed: BTreeSet<String>,
            inner_finally: Option<usize>,
            try_closed: Option<BTreeSet<String>>,
        },
        ResumeBlock {
            parent_block: usize,
            resume_idx: usize,
            base_closed: BTreeSet<String>,
        },
    }

    let mut stack = vec![CollectFrame::Scan {
        block_id: root_block,
        idx: 0,
        closed: BTreeSet::new(),
    }];
    let mut last_closed = BTreeSet::new();

    while let Some(frame) = stack.pop() {
        match frame {
            CollectFrame::ResumeBlock {
                parent_block,
                resume_idx,
                mut base_closed,
            } => {
                base_closed.extend(last_closed);
                last_closed = BTreeSet::new();
                stack.push(CollectFrame::Scan {
                    block_id: parent_block,
                    idx: resume_idx,
                    closed: base_closed,
                });
            }
            CollectFrame::TryBlock {
                parent_block,
                resume_idx,
                mut base_closed,
                inner_finally,
                try_closed,
            } => {
                if let Some(mut tc) = try_closed {
                    // Returning from inner `finally` after closing `try` resources.
                    tc.extend(last_closed);
                    base_closed.extend(tc);
                    last_closed = BTreeSet::new();
                    stack.push(CollectFrame::Scan {
                        block_id: parent_block,
                        idx: resume_idx,
                        closed: base_closed,
                    });
                } else if let Some(fid) = inner_finally {
                    let captured = std::mem::take(&mut last_closed);
                    stack.push(CollectFrame::TryBlock {
                        parent_block,
                        resume_idx,
                        base_closed,
                        inner_finally: None,
                        try_closed: Some(captured),
                    });
                    stack.push(CollectFrame::Scan {
                        block_id: fid,
                        idx: 0,
                        closed: BTreeSet::new(),
                    });
                } else {
                    base_closed.extend(std::mem::take(&mut last_closed));
                    stack.push(CollectFrame::Scan {
                        block_id: parent_block,
                        idx: resume_idx,
                        closed: base_closed,
                    });
                }
            }
            CollectFrame::IfBranch {
                parent_block,
                resume_idx,
                mut base_closed,
                mut remaining,
                has_else,
                guard_cond,
                mut accum_intersection,
                is_single_guarded_if,
            } => {
                let branch_set = std::mem::take(&mut last_closed);
                if is_single_guarded_if {
                    if let Some(ref cond) = guard_cond {
                        for var in branch_set {
                            if is_guard_for_var(cond, &var) {
                                base_closed.insert(var);
                            }
                        }
                    }
                    stack.push(CollectFrame::Scan {
                        block_id: parent_block,
                        idx: resume_idx,
                        closed: base_closed,
                    });
                } else {
                    accum_intersection = Some(match accum_intersection {
                        Some(prev) => prev.intersection(&branch_set).cloned().collect(),
                        None => branch_set,
                    });
                    if let Some(next_id) = remaining.pop() {
                        stack.push(CollectFrame::IfBranch {
                            parent_block,
                            resume_idx,
                            base_closed,
                            remaining,
                            has_else,
                            guard_cond,
                            accum_intersection,
                            is_single_guarded_if: false,
                        });
                        stack.push(CollectFrame::Scan {
                            block_id: next_id,
                            idx: 0,
                            closed: BTreeSet::new(),
                        });
                    } else {
                        if has_else && let Some(common) = accum_intersection {
                            base_closed.extend(common);
                        }
                        stack.push(CollectFrame::Scan {
                            block_id: parent_block,
                            idx: resume_idx,
                            closed: base_closed,
                        });
                    }
                }
            }
            CollectFrame::Scan {
                block_id,
                mut idx,
                mut closed,
            } => {
                let children = &nodes[block_id].children;
                let mut suspended = false;

                while idx < children.len() {
                    match children[idx] {
                        StmtItem::Op(op_idx) => {
                            idx += 1;
                            match &ops[op_idx] {
                                UirOp::ResourceRelease { target, .. } => {
                                    let norm = target.trim();
                                    if !norm.is_empty() {
                                        closed.insert(norm.to_string());
                                    }
                                }
                                UirOp::Return { .. } | UirOp::Raise { .. } => break,
                                _ => {}
                            }
                        }
                        StmtItem::Block(child_id) => {
                            let child_kind = nodes[child_id].kind;
                            if is_nested_item_scope(child_kind) {
                                idx += 1;
                                continue;
                            }
                            match child_kind {
                                ScopeKind::If => {
                                    let (branches, has_else, chain_end) =
                                        collect_if_chain(nodes, ops, children, idx);
                                    let guard_cond =
                                        first_branch_cond(nodes, ops, child_id).map(str::to_string);
                                    let is_single_guarded =
                                        branches.len() == 1 && !has_else && guard_cond.is_some();
                                    let mut remaining: Vec<usize> =
                                        branches.into_iter().rev().collect();
                                    if let Some(first_id) = remaining.pop() {
                                        suspended = true;
                                        stack.push(CollectFrame::IfBranch {
                                            parent_block: block_id,
                                            resume_idx: chain_end,
                                            base_closed: std::mem::take(&mut closed),
                                            remaining,
                                            has_else,
                                            guard_cond,
                                            accum_intersection: None,
                                            is_single_guarded_if: is_single_guarded,
                                        });
                                        stack.push(CollectFrame::Scan {
                                            block_id: first_id,
                                            idx: 0,
                                            closed: BTreeSet::new(),
                                        });
                                        break;
                                    }
                                    idx = chain_end;
                                }
                                ScopeKind::Try => {
                                    let (_excepts, _else_b, inner_finally, chain_end) =
                                        collect_try_chain(nodes, children, idx);
                                    suspended = true;
                                    stack.push(CollectFrame::TryBlock {
                                        parent_block: block_id,
                                        resume_idx: chain_end,
                                        base_closed: std::mem::take(&mut closed),
                                        inner_finally,
                                        try_closed: None,
                                    });
                                    stack.push(CollectFrame::Scan {
                                        block_id: child_id,
                                        idx: 0,
                                        closed: BTreeSet::new(),
                                    });
                                    break;
                                }
                                ScopeKind::With | ScopeKind::Block => {
                                    suspended = true;
                                    stack.push(CollectFrame::ResumeBlock {
                                        parent_block: block_id,
                                        resume_idx: idx + 1,
                                        base_closed: std::mem::take(&mut closed),
                                    });
                                    stack.push(CollectFrame::Scan {
                                        block_id: child_id,
                                        idx: 0,
                                        closed: BTreeSet::new(),
                                    });
                                    break;
                                }
                                // Loops may run zero times, so closes inside them are conditional.
                                _ => {
                                    idx += 1;
                                }
                            }
                        }
                    }
                }

                if !suspended {
                    last_closed = closed;
                }
            }
        }
    }

    last_closed
}
