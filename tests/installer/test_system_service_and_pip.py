"""Focused tests for installer.system helpers."""
from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

from installer import system as sysmod


@dataclass
class _CmdResult:
    returncode: int = 0
    stdout: str = ""
    stderr: str = ""


UNIT = "meshcore-packet-capture.service"
TEMPLATE = Path(__file__).resolve().parents[2] / "packaging" / "systemd" / UNIT


@pytest.fixture
def systemd_install(tmp_path, monkeypatch):
    install_dir = tmp_path / "install"
    install_dir.mkdir()
    (install_dir / UNIT).write_text(TEMPLATE.read_text())
    unit_dir = tmp_path / "system"
    unit_dir.mkdir()
    monkeypatch.setattr(sysmod, "_SYSTEMD_DIR", unit_dir)
    monkeypatch.setattr(sysmod, "prompt_yes_no", lambda *_: False)
    calls = []

    def run(cmd, **kwargs):
        assert cmd[0] == "systemctl"
        calls.append(cmd[1:])
        return _CmdResult()

    monkeypatch.setattr(sysmod, "run_cmd", run)
    monkeypatch.setattr(sysmod, "check_service_health", lambda kind: calls.append(["health", kind]))
    return install_dir, unit_dir / UNIT, calls


def test_install_systemd_only_rewrites_user_group(systemd_install):
    install_dir, unit, calls = systemd_install
    assert sysmod.install_systemd_service(str(install_dir), "/etc", "svc-user")
    expected = TEMPLATE.read_text().replace("User=meshcore-capture", "User=svc-user")
    expected = expected.replace("Group=meshcore-capture", "Group=svc-user")
    assert unit.read_text() == expected
    assert calls == [["daemon-reload"]]


def test_install_systemd_requires_template(systemd_install):
    install_dir, unit, calls = systemd_install
    (install_dir / UNIT).unlink()
    with pytest.raises(FileNotFoundError):
        sysmod.install_systemd_service(str(install_dir), "/etc", "svc-user")
    assert not unit.exists()
    assert calls == []


@pytest.mark.parametrize("active", [True, False])
def test_systemd_restart_only_after_reload(systemd_install, monkeypatch, active):
    install_dir, unit, calls = systemd_install
    unit.write_text("old unit")
    run = sysmod.run_cmd

    def run_update(cmd, **kwargs):
        result = run(cmd, **kwargs)
        if cmd[1] == "is-active":
            result.returncode = 0 if active else 3
        if cmd[1] == "daemon-reload":
            assert "User=svc-user" in unit.read_text()
        return result

    monkeypatch.setattr(sysmod, "run_cmd", run_update)
    assert sysmod.install_systemd_service(str(install_dir), "/etc", "svc-user", is_update=True, auto=True)
    expected = [["is-active", UNIT], ["daemon-reload"]]
    if active:
        expected.extend([["restart", UNIT], ["health", "systemd"]])
    assert calls == expected


def test_failed_unit_write_leaves_process_running(systemd_install, monkeypatch):
    install_dir, unit, calls = systemd_install
    unit.write_text("old unit")

    def fail_write(self, content):
        raise OSError("write failed")

    monkeypatch.setattr(Path, "write_text", fail_write)
    with pytest.raises(OSError, match="write failed"):
        sysmod.install_systemd_service(str(install_dir), "/etc", "svc-user", is_update=True)
    assert calls == [["is-active", UNIT]]


def test_failed_reload_leaves_process_running(systemd_install, monkeypatch):
    install_dir, unit, calls = systemd_install
    unit.write_text("old unit")
    run = sysmod.run_cmd

    def fail_reload(cmd, **kwargs):
        result = run(cmd, **kwargs)
        if cmd[1] == "daemon-reload":
            raise subprocess.CalledProcessError(1, cmd)
        return result

    monkeypatch.setattr(sysmod, "run_cmd", fail_reload)
    with pytest.raises(subprocess.CalledProcessError):
        sysmod.install_systemd_service(str(install_dir), "/etc", "svc-user", is_update=True)
    assert calls == [["is-active", UNIT], ["daemon-reload"]]


def test_create_system_user_adds_serial_and_bluetooth_groups(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[list[str]] = []

    def _fake_run(cmd: list[str], **_kwargs) -> _CmdResult:
        calls.append(cmd)
        if cmd[:2] == ["getent", "group"]:
            return _CmdResult(returncode=0)
        if cmd[0] == "id":
            return _CmdResult(returncode=0)
        return _CmdResult(returncode=0)

    monkeypatch.setattr(sysmod.platform, "system", lambda: "Linux")
    monkeypatch.setattr(sysmod, "run_cmd", _fake_run)

    sysmod.create_system_user("svc-user", str(tmp_path / "install"))

    assert (
        ["usermod", "-aG", "dialout", "svc-user"] in calls
        or ["usermod", "-aG", "uucp", "svc-user"] in calls
    )
    assert ["usermod", "-aG", "bluetooth", "svc-user"] in calls


def test_pip_install_project_calls_expected_command(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    install_dir = tmp_path / "install"
    pip_path = install_dir / "venv" / "bin" / "pip"
    pip_path.parent.mkdir(parents=True, exist_ok=True)
    pip_path.write_text("#!/bin/sh\n")

    calls: list[list[str]] = []
    monkeypatch.setattr(sysmod, "run_cmd", lambda cmd, **_k: calls.append(cmd) or _CmdResult(returncode=0))

    sysmod.pip_install_project(str(install_dir), upgrade=True)
    assert calls == [[str(pip_path), "install", "--quiet", "--upgrade", str(install_dir)]]


def test_pip_install_project_requires_venv_pip(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        sysmod.pip_install_project(str(tmp_path / "missing"))


def test_docker_group_args_resolves_gid(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        sysmod.grp, "getgrnam",
        lambda name: type("G", (), {"gr_gid": 4242})(),
    )
    assert sysmod.docker_group_args("meshcore-capture") == ["--group-add", "4242"]


def test_docker_group_args_empty_when_no_user_or_group(monkeypatch: pytest.MonkeyPatch) -> None:
    assert sysmod.docker_group_args("") == []

    def _raise(name):
        raise KeyError(name)

    monkeypatch.setattr(sysmod.grp, "getgrnam", _raise)
    assert sysmod.docker_group_args("nonexistent") == []
