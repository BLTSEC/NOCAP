# Changelog

## Unreleased

## 2.3.3 — 2026-12-09

Replaces the per-location route checks with one rule covering the whole route,
from the workspace to the capture directory.

### Fixed

- A target that resolves into a `.nocap` directory through a symlink is
  rejected. 2.3.2 checked only below the capture root, so a symlinked target
  could make `.nocap` the root itself, where `cap meta sync` skips captures.
- A workspace path that is a symlink loop produces a normal `nocap:` error
  instead of a traceback on Python 3.11 and 3.12.

### Changed

- Every resolved route component, from the workspace through the target,
  prefix, and subdirectory, must not be `.nocap`, must be resolvable, and must
  be a directory if it exists. Dry run, live capture, `cap grab`, and readers
  such as `cap status` apply the same rule.

## 2.3.2 — 2026-12-09

Closes symlink gaps in the 2.3.1 route validation.

### Fixed

- Routes that resolve into the reserved `.nocap` directory through a symlink
  are rejected. 2.3.1 checked only the literal path, so a symlink such as
  `alias -> .nocap` still placed captures where `cap meta sync` skips them.
- Symlink loops in a target, prefix, or subdirectory produce a normal `nocap:`
  error from dry run, live capture, and `cap grab`. Previously Python 3.11 and
  3.12 showed a traceback, and Python 3.13+ accepted the route in a dry run and
  then crashed during live capture.

## 2.3.1 — 2026-12-09

Makes routing match the documented fail-closed contract.

### Fixed

- An explicit workspace (`NOCAP_WORKSPACE` or `capture.workspace`) with no
  resolvable target now fails instead of writing captures to the current
  directory. Set `TACMUX_TARGET` or `TARGET`, or unset the workspace, to
  continue. This applies to every command that resolves the active root,
  including `cap ls`, `cap timeline`, and `cap status`.
- `NOCAP_ROUTE_PREFIX` and capture subdirectories that cross a regular file are
  rejected before capture. Previously a dry run reported a destination that a
  live capture then crashed on.
- Routes into the reserved `.nocap` directory are rejected. Such captures were
  skipped by `cap meta sync` during recovery.
- Dry run, live capture, and `cap grab` share the same route validation.

### Documentation

- The quickstart uses `RHOST` for the scanned host, because exporting `TARGET`
  changes where NOCAP writes.

## 2.3.0 — 2026-09-02

### Added

- `NOCAP_ROUTE_PREFIX` places automatically routed captures below one validated,
  relative prefix while retaining a single metadata root. TACMUX uses it to
  group files by target without fragmenting the engagement timeline.
- Capture metadata records the complete prefixed route for live and `grab`
  captures.

## 2.2.0 — 2026-09-01

Removes obsolete TACMUX v1 compatibility and makes the current evidence
boundary explicit.

### Removed

- `cap logs`. Use `cap browse` for selected NOCAP captures and TACMUX
  **Documents** for continuous pane logs and routed evidence.
- The legacy `LOADOUT_TARGET` routing input. Export `TACMUX_TARGET` instead.
- Target recovery from legacy `op_*` tmux session names. Set explicit
  TACMUX/NOCAP context, or use `TARGET` for standalone routing.

### Unchanged

- Capture files and `.nocap` metadata remain ordinary local files.
- Explicit workspaces still fail closed.
- `cap meta sync` remains the supported reconciliation step after copying
  older captures.

## 2.1.0 — 2026-08-27

Aligns automatic routing with the phase of work.

### Changed

- Routes NetExec, Certipy, and Kerbrute by action instead of tool name alone.
- Sends credential attacks to `exploitation` and credential acquisition or
  dumps to `loot`.
- Applies launcher normalization and configured route overrides before
  built-in action routing.
- Explicit `-s` routes still take precedence. TACMUX continues to own
  continuous `logs`.

### Added

- `reports` as a positional phase directory; `notes` remains available.
- Route coverage for wrapped commands and common AD workflows.

## 2.0.0 — 2026-08-26

Turns captured terminal output into a small local evidence history.

### Added

- Capture tracking with stable IDs, hashes, tags, rename/delete history, and
  lifecycle commands.
- `cap timeline`, bounded Markdown review packets, and JSON/Markdown metadata
  exports.
- Privacy-safe filenames, target-aware routing, and configurable tool aliases
  and routes.

### Changed

- `cap ls` is the bounded non-interactive list and `cap browse` the fzf picker.
- Default rendering stays non-lossy; `--compact` enables intentional
  ANSI/backspace cleanup.
- Intelligence stays local: no AI provider, model, upload path, or inference
  dependency.
