"""CLI regressions for fail-closed workspaces and unusable route prefixes."""

from __future__ import annotations

import pytest

import nocap.cli as cli
import nocap.subcommands as subcommands


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    (root / "target").mkdir(parents=True)
    monkeypatch.setenv("NOCAP_WORKSPACE", str(root))
    return root


@pytest.fixture
def elsewhere(tmp_path, monkeypatch):
    cwd = tmp_path / "elsewhere"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    return cwd


def _all_files(path):
    return sorted(p for p in path.rglob("*") if p.is_file())


# --- explicit workspace without a target ---------------------------------


@pytest.mark.parametrize("argv", [["-D", "id"], ["-n", "x", "true"]])
def test_env_workspace_without_target_fails_closed(argv, workspace, elsewhere, capsys):
    with pytest.raises(SystemExit, match="2"):
        cli._main(argv)

    assert "no target is set" in capsys.readouterr().err
    assert _all_files(elsewhere) == []
    assert not (elsewhere / ".nocap").exists()


def test_config_file_workspace_without_target_fails_closed(tmp_path, elsewhere, capsys):
    root = tmp_path / "workspace"
    root.mkdir()
    config = tmp_path / "config" / "nocap" / "config.toml"
    config.parent.mkdir(parents=True)
    config.write_text(f'[capture]\nworkspace = "{root}"\n', encoding="utf-8")

    with pytest.raises(SystemExit, match="2"):
        cli._main(["-D", "id"])

    assert "no target is set" in capsys.readouterr().err


def test_explicit_workspace_without_target_fails_closed_for_readers(workspace, elsewhere):
    with pytest.raises(SystemExit, match="2"):
        subcommands._cmd_status([])


def test_default_workspace_without_target_still_uses_cwd(elsewhere, capsys):
    with pytest.raises(SystemExit, match="0"):
        cli._main(["-D", "id"])

    assert capsys.readouterr().out.strip() == str(elsewhere.resolve() / "id.txt")


def test_explicit_workspace_with_target_still_routes(workspace, elsewhere, monkeypatch, capsys):
    monkeypatch.setenv("TARGET", "target")

    with pytest.raises(SystemExit, match="0"):
        cli._main(["-D", "id"])

    assert capsys.readouterr().out.strip() == str(workspace.resolve() / "target" / "id.txt")


# --- route prefixes that cannot hold captures ----------------------------


@pytest.fixture
def routed(workspace, monkeypatch):
    monkeypatch.setenv("TACMUX_TARGET", "target")
    return workspace / "target"


@pytest.mark.parametrize("argv", [["-D", "id"], ["-n", "x", "true"]])
def test_prefix_naming_a_file_is_rejected_by_dry_run_and_live(argv, routed, monkeypatch, capsys):
    (routed / "WEB01").write_text("not a directory", encoding="utf-8")
    monkeypatch.setenv("NOCAP_ROUTE_PREFIX", "WEB01")

    with pytest.raises(SystemExit, match="2"):
        cli._main(argv)

    assert "not a directory" in capsys.readouterr().err
    assert _all_files(routed) == [routed / "WEB01"]


def test_prefix_below_a_file_is_rejected(routed, monkeypatch, capsys):
    (routed / "WEB01").write_text("not a directory", encoding="utf-8")
    monkeypatch.setenv("NOCAP_ROUTE_PREFIX", "WEB01/deeper")

    with pytest.raises(SystemExit, match="2"):
        cli._main(["-D", "id"])

    assert "not a directory" in capsys.readouterr().err


def test_subdir_naming_a_file_is_rejected(routed, capsys):
    (routed / "recon").write_text("not a directory", encoding="utf-8")

    with pytest.raises(SystemExit, match="2"):
        cli._main(["-D", "-s", "recon", "id"])

    assert "not a directory" in capsys.readouterr().err


@pytest.mark.parametrize("prefix", [".nocap", ".NOCAP", "WEB01/.nocap", ".nocap/records"])
@pytest.mark.parametrize("argv", [["-D", "id"], ["-n", "x", "true"]])
def test_reserved_metadata_prefix_is_rejected(prefix, argv, routed, monkeypatch, capsys):
    monkeypatch.setenv("NOCAP_ROUTE_PREFIX", prefix)

    with pytest.raises(SystemExit, match="2"):
        cli._main(argv)

    assert "reserved .nocap" in capsys.readouterr().err
    assert not list(routed.rglob("*.txt"))


def test_reserved_metadata_subdir_is_rejected(routed, capsys):
    with pytest.raises(SystemExit, match="2"):
        cli._main(["-D", "-s", ".nocap", "id"])

    assert "reserved .nocap" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("prefix", "message"),
    [("WEB01", "not a directory"), (".nocap", "reserved .nocap")],
)
def test_grab_rejects_unusable_prefix(prefix, message, routed, tmp_path, monkeypatch, capsys):
    (routed / "WEB01").write_text("not a directory", encoding="utf-8")
    monkeypatch.setenv("NOCAP_ROUTE_PREFIX", prefix)
    monkeypatch.setenv("TMUX", "1")
    monkeypatch.setattr(subcommands, "_LAST_FILE", tmp_path / "cache" / "last")
    monkeypatch.setattr(subcommands, "_tmux_scrollback", lambda: "$ whoami\nroot\n$ cap grab\n")

    with pytest.raises(SystemExit, match="2"):
        subcommands._cmd_grab(["whoami"])

    assert message in capsys.readouterr().err
    assert not list(routed.rglob("*.txt"))


# --- routes that only reach .nocap or fail through symlinks --------------


@pytest.fixture
def linked(routed):
    (routed / ".nocap" / "records").mkdir(parents=True)
    (routed / "sneaky").symlink_to(".nocap")
    (routed / "deep").symlink_to(".nocap/records")
    (routed / "loopA").symlink_to("loopB")
    (routed / "loopB").symlink_to("loopA")
    return routed


@pytest.mark.parametrize("prefix", ["sneaky", "deep", "sneaky/records"])
@pytest.mark.parametrize("argv", [["-D", "id"], ["-n", "x", "true"]])
def test_prefix_symlinked_into_metadata_is_rejected(prefix, argv, linked, monkeypatch, capsys):
    monkeypatch.setenv("NOCAP_ROUTE_PREFIX", prefix)

    with pytest.raises(SystemExit, match="2"):
        cli._main(argv)

    assert "resolves into the reserved .nocap" in capsys.readouterr().err
    assert not list(linked.rglob("*.txt"))


def test_subdir_symlinked_into_metadata_is_rejected(linked, capsys):
    with pytest.raises(SystemExit, match="2"):
        cli._main(["-D", "-s", "sneaky", "id"])

    assert "resolves into the reserved .nocap" in capsys.readouterr().err


def test_symlink_to_ordinary_directory_still_routes(linked, capsys):
    (linked / "real").mkdir()
    (linked / "alias").symlink_to("real")

    with pytest.raises(SystemExit, match="0"):
        cli._main(["-D", "-s", "alias", "id"])

    assert capsys.readouterr().out.strip() == str(linked.resolve() / "real" / "id.txt")


@pytest.mark.parametrize("prefix", ["loopA", "loopA/deeper"])
@pytest.mark.parametrize("argv", [["-D", "id"], ["-n", "x", "true"]])
def test_prefix_symlink_loop_is_a_clean_error(prefix, argv, linked, monkeypatch, capsys):
    monkeypatch.setenv("NOCAP_ROUTE_PREFIX", prefix)

    with pytest.raises(SystemExit, match="2"):
        cli._main(argv)

    assert "symlink loop" in capsys.readouterr().err
    assert not list(linked.rglob("*.txt"))


def test_target_symlink_loop_is_a_clean_error(linked, monkeypatch, capsys):
    monkeypatch.setenv("TACMUX_TARGET", "target/loopA")

    with pytest.raises(SystemExit, match="2"):
        cli._main(["-D", "id"])

    assert "nocap:" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("prefix", "message"),
    [("sneaky", "resolves into the reserved .nocap"), ("loopA", "symlink loop")],
)
def test_grab_rejects_symlinked_prefix(prefix, message, linked, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("NOCAP_ROUTE_PREFIX", prefix)
    monkeypatch.setenv("TMUX", "1")
    monkeypatch.setattr(subcommands, "_LAST_FILE", tmp_path / "cache" / "last")
    monkeypatch.setattr(subcommands, "_tmux_scrollback", lambda: "$ whoami\nroot\n$ cap grab\n")

    with pytest.raises(SystemExit, match="2"):
        subcommands._cmd_grab(["whoami"])

    assert message in capsys.readouterr().err
    assert not list(linked.rglob("*.txt"))


# --- the whole route, workspace to capture directory ---------------------


@pytest.fixture
def ws_links(workspace):
    (workspace / "target" / ".nocap" / "records").mkdir(parents=True)
    (workspace / "sneaky").symlink_to("target/.nocap")
    (workspace / "via").symlink_to("target")
    return workspace


@pytest.mark.parametrize("target", ["sneaky", "via/.nocap"])
def test_target_resolving_into_metadata_is_rejected(target, ws_links, elsewhere, monkeypatch, capsys):
    monkeypatch.setenv("TARGET", target)

    with pytest.raises(SystemExit, match="2"):
        cli._main(["-D", "id"])

    assert "nocap:" in capsys.readouterr().err
    assert not list(ws_links.rglob("*.txt"))


@pytest.mark.parametrize("argv", [["-D", "id"], ["-n", "x", "true"]])
def test_target_symlinked_into_metadata_is_rejected(argv, ws_links, elsewhere, monkeypatch, capsys):
    monkeypatch.setenv("TACMUX_TARGET", "sneaky")

    with pytest.raises(SystemExit, match="2"):
        cli._main(argv)

    assert "resolves into the reserved .nocap" in capsys.readouterr().err
    assert not list(ws_links.rglob("*.txt"))


def test_target_symlinked_into_metadata_is_rejected_for_readers(ws_links, elsewhere, monkeypatch):
    monkeypatch.setenv("TACMUX_TARGET", "sneaky")

    with pytest.raises(SystemExit, match="2"):
        subcommands._cmd_status([])


def test_grab_rejects_target_symlinked_into_metadata(ws_links, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("TACMUX_TARGET", "sneaky")
    monkeypatch.setenv("TMUX", "1")
    monkeypatch.setattr(subcommands, "_LAST_FILE", tmp_path / "cache" / "last")
    monkeypatch.setattr(subcommands, "_tmux_scrollback", lambda: "$ whoami\nroot\n$ cap grab\n")

    with pytest.raises(SystemExit, match="2"):
        subcommands._cmd_grab(["whoami"])

    assert "resolves into the reserved .nocap" in capsys.readouterr().err
    assert not list(ws_links.rglob("*.txt"))


def test_target_symlink_to_ordinary_directory_still_routes(ws_links, elsewhere, monkeypatch, capsys):
    monkeypatch.setenv("TARGET", "via")

    with pytest.raises(SystemExit, match="0"):
        cli._main(["-D", "id"])

    assert capsys.readouterr().out.strip() == str(ws_links.resolve() / "target" / "id.txt")


@pytest.fixture
def looping_workspace(tmp_path):
    (tmp_path / "wsA").symlink_to("wsB")
    (tmp_path / "wsB").symlink_to("wsA")
    return tmp_path / "wsA"


@pytest.mark.parametrize("argv", [["-D", "id"], ["-n", "x", "true"]])
def test_env_workspace_symlink_loop_is_a_clean_error(argv, looping_workspace, elsewhere, monkeypatch, capsys):
    monkeypatch.setenv("NOCAP_WORKSPACE", str(looping_workspace))
    monkeypatch.setenv("TARGET", "target")

    with pytest.raises(SystemExit, match="2"):
        cli._main(argv)

    err = capsys.readouterr().err
    assert err.startswith("nocap: workspace cannot be resolved (symlink loop?)")


def test_config_workspace_symlink_loop_is_a_clean_error(looping_workspace, tmp_path, elsewhere, capsys):
    config = tmp_path / "config" / "nocap" / "config.toml"
    config.parent.mkdir(parents=True)
    config.write_text(f'[capture]\nworkspace = "{looping_workspace}"\n', encoding="utf-8")

    with pytest.raises(SystemExit, match="2"):
        subcommands._cmd_status([])

    assert capsys.readouterr().err.startswith("nocap: workspace cannot be resolved (symlink loop?)")
