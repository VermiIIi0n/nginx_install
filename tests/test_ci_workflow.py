"""The container-build workflow checks what install and uninstall did."""

from __future__ import annotations

from pathlib import Path
import subprocess

import yaml

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "container-build.yml"


def _install_script() -> str:
    jobs = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
    [step] = [s for s in jobs["install"]["steps"] if s.get("name") == "Install the bundle and uninstall it"]
    return step["run"]


def test_the_install_job_checks_the_configured_nginx_binary() -> None:
    script = _install_script()
    lines = [line.strip() for line in script.splitlines()]
    install = next(i for i, line in enumerate(lines) if " install bundle.tar.gz " in line)
    uninstall = next(i for i, line in enumerate(lines) if " uninstall -c config.yaml" in line)
    # The binary's path is the config's core.sbin_path, read before install.
    read = next(i for i, line in enumerate(lines) if "core.sbin_path" in line)
    assert read < install < uninstall
    between = "\n".join(lines[install + 1 : uninstall])
    assert 'test -x "$sbin"' in between and 'test -f "$sbin"' in between
    after = "\n".join(lines[uninstall + 1 :])
    assert 'test -e "$sbin"' in after and 'test -L "$sbin"' in after


def test_the_install_script_is_valid_sh() -> None:
    proc = subprocess.run(["sh", "-n"], input=_install_script(), text=True, capture_output=True)
    assert proc.returncode == 0, proc.stderr
