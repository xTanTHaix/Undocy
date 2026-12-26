//! Automatic reset-hook detection for discovered Python, Rust, and PyO3 targets.

use crate::manifest::{ResetStrategy, TargetEntry, TargetKind};

/// Select the fastest safe reset strategy from statically extracted target actions.
#[must_use]
pub fn detect_reset_strategy(target: &TargetEntry) -> ResetStrategy {
    // 1. Prefer explicit HTTP reset endpoints when scanning web/IPC services.
    for action in &target.actions {
        let ep = action.entrypoint.to_ascii_lowercase();
        let name = action.name.to_ascii_lowercase();
        if ep.contains("/reset") || ep.contains("/__reset") {
            let path = ep
                .split_whitespace()
                .find(|tok| tok.starts_with('/'))
                .unwrap_or("/reset")
                .to_owned();
            return ResetStrategy::HttpEndpoint { path };
        }
        if name == "reset_fn" && target.kind == TargetKind::PyO3Bridge {
            return ResetStrategy::FfiResetFn {
                symbol: action.name.clone(),
            };
        }
        if matches!(name.as_str(), "reset" | "clear_state" | "reinit")
            && matches!(
                target.kind,
                TargetKind::PythonClass | TargetKind::RustStateMachine
            )
        {
            return ResetStrategy::ExplicitMethod {
                method_name: action.name.clone(),
            };
        }
    }

    // 2. Class constructors allow cheap in-worker re-instantiation alongside pool reset.
    if target.kind == TargetKind::PythonClass
        && let Some(sym) = &target.symbol
    {
        return ResetStrategy::Reinstantiate {
            constructor: format!("{sym}()"),
        };
    }

    // 3. Stdio command reset hint for Rust binaries exposing a `reset` action.
    if target.kind == TargetKind::RustBinary
        && target
            .actions
            .iter()
            .any(|a| a.name.eq_ignore_ascii_case("reset"))
    {
        return ResetStrategy::StdioCommand {
            command: "reset".to_owned(),
        };
    }

    // 4. Platform-native fast-reset fallbacks.
    match target.kind {
        TargetKind::PythonModule | TargetKind::PythonHttpApp | TargetKind::PyO3Bridge => {
            if cfg!(unix) {
                ResetStrategy::ForkCow
            } else {
                ResetStrategy::WorkerPoolReinit
            }
        }
        _ => ResetStrategy::ProcessRespawn,
    }
}
