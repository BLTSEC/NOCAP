"""Engagement and capture-directory resolution for NOCAP."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from nocap.config import Settings, load_settings

_METADATA_DIR = ".nocap"


def _safe_relative(value: str, *, label: str) -> Path:
    candidate = Path(value)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise ValueError(f"{label} must be a relative path without '..'")
    if not candidate.parts or any(part in {"", "."} for part in candidate.parts):
        raise ValueError(f"{label} must name a relative path")
    if any(part.casefold() == _METADATA_DIR for part in candidate.parts):
        raise ValueError(f"{label} must not route into the reserved {_METADATA_DIR} directory")
    return candidate


def _resolve(path: Path, *, label: str) -> Path:
    """Resolve symlinks, reporting loops and OS errors as ``ValueError``.

    Python < 3.13 raises ``RuntimeError`` on a symlink loop; newer versions
    return the unresolved path, which ``_check_route`` rejects.
    """
    try:
        return path.resolve(strict=False)
    except (RuntimeError, OSError) as exc:
        raise ValueError(f"{label} cannot be resolved (symlink loop?): {path}") from exc


def _contained(root: Path, candidate: Path, *, label: str) -> Path:
    resolved_root = _resolve(root, label="workspace root")
    resolved = _resolve(candidate, label=label)
    if not resolved.is_relative_to(resolved_root):
        raise ValueError(f"{label} escapes workspace {resolved_root}")
    return resolved


def _tmux_target() -> str:
    if not os.environ.get("TMUX"):
        return ""
    try:
        result = subprocess.run(
            ["tmux", "show-environment", "TACMUX_TARGET"],
            capture_output=True,
            text=True,
            timeout=2,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if result.returncode != 0:
        return ""
    value = result.stdout.strip()
    return value.partition("=")[2].strip() if value.startswith("TACMUX_TARGET=") else ""



def _target_value() -> tuple[str, str]:
    value = os.environ.get("TACMUX_TARGET", "").strip()
    if value:
        return value, "TACMUX_TARGET"
    value = _tmux_target()
    if value:
        return value, "tmux TACMUX_TARGET"
    value = os.environ.get("TARGET", "").strip()
    if value:
        return value, "TARGET"
    return "", ""


def _get_base_dir(settings: Settings | None = None) -> Path | None:
    """Return the active target root, or ``None`` for cwd fallback.

    Explicit target/workspace configuration fails closed: an explicit workspace
    without a resolvable target is an error. Only the untouched standalone
    default may fall back to the current directory.
    """
    settings = settings or load_settings()
    workspace = settings.workspace.expanduser()
    target, source = _target_value()

    if settings.workspace_explicit and not workspace.is_dir():
        raise ValueError(f"configured workspace does not exist: {workspace}")
    if not target:
        if settings.workspace_explicit:
            raise ValueError(
                f"workspace {workspace} is configured but no target is set; "
                "export TACMUX_TARGET or TARGET, or unset the configured workspace"
            )
        return None
    if not workspace.is_dir():
        raise ValueError(f"{source} is set but workspace does not exist: {workspace}")

    relative = _safe_relative(target, label=source)
    resolved = _contained(workspace, workspace / relative, label=source)
    _check_route(_resolve(workspace, label="workspace"), resolved)
    if not resolved.is_dir():
        raise ValueError(f"{source} target does not exist: {resolved}")
    return resolved


def _get_output_dir(subdir: str = "", settings: Settings | None = None) -> Path:
    """Resolve a capture directory without allowing base-directory escapes."""
    root = _get_base_dir(settings) or Path.cwd().resolve()
    base = root
    prefix = os.environ.get("NOCAP_ROUTE_PREFIX", "").strip()
    if prefix:
        relative_prefix = _safe_relative(prefix, label="NOCAP_ROUTE_PREFIX")
        base = _contained(base, base / relative_prefix, label="NOCAP_ROUTE_PREFIX")
    if subdir and Path(subdir).parts not in {(), (".",)}:
        relative = _safe_relative(subdir, label="subdir")
        base = _contained(base, base / relative, label="subdir")
    _check_route(root, base)
    return base


def _check_route(anchor: Path, path: Path) -> None:
    """The single routing rule, applied to every resolved capture path.

    ``anchor`` and ``path`` are both fully resolved, ``path`` lies under
    ``anchor``. Every component between them must:

    - not be a ``.nocap`` directory (``cap meta sync`` skips those captures),
      however it was reached: literally or through any symlink;
    - not still be a symlink, which after resolution means it could not be
      resolved: a loop on Python 3.13+ (older versions raise in ``_resolve``);
    - be a directory if it already exists, so a later ``mkdir`` succeeds.

    It runs from the workspace to the target root and from the target root to
    the capture directory, so the whole route is covered and dry run, live
    capture, and grab reach the same verdict before any write.
    """
    current = anchor
    for part in path.relative_to(anchor).parts:
        current = current / part
        if part.casefold() == _METADATA_DIR:
            raise ValueError(
                f"capture path resolves into the reserved {_METADATA_DIR} directory: {path}"
            )
        if current.is_symlink():
            raise ValueError(f"capture path cannot be resolved (symlink loop?): {current}")
        if current.exists() and not current.is_dir():
            raise ValueError(f"capture path component is not a directory: {current}")


def _route_label(subdir: str = "") -> str:
    """Return the metadata route after applying an optional TACMUX prefix."""
    parts: list[str] = []
    prefix = os.environ.get("NOCAP_ROUTE_PREFIX", "").strip()
    if prefix:
        parts.append(_safe_relative(prefix, label="NOCAP_ROUTE_PREFIX").as_posix())
    if subdir and Path(subdir).parts not in {(), (".",)}:
        parts.append(_safe_relative(subdir, label="subdir").as_posix())
    return "/".join(parts)


def _active_root(settings: Settings | None = None) -> Path:
    """Return the root under which capture paths and metadata are scoped."""
    return (_get_base_dir(settings) or Path.cwd()).resolve(strict=False)


def _ensure_contained(root: Path, path: Path, *, label: str = "path") -> Path:
    """Validate an arbitrary path against an active root."""
    candidate = path if path.is_absolute() else root / path
    return _contained(root, candidate, label=label)
