import pytest
import os.path
from itertools import product
from functools import partial


@pytest.fixture(params=["core", "full"])
async def conf(request):
    yield request.param


# One coherent synthetic machine, which builds and installs in tests share
# unless a test is marked real_buildenv: a build records it, and the server
# checks compare a prebuilt nginx with it, so they run in general tests.
# A staged nginx for that machine: an x86-64 ELF header (e_machine 62).
FAKE_ELF = b"\x7fELF" + bytes([2, 1]) + b"\0" * 12 + (62).to_bytes(2, "little") + b"\0" * 44

SYNTHETIC_CPU_FLAGS = frozenset(
    {"fpu", "sse", "sse2", "pni", "ssse3", "sse4_1", "sse4_2", "popcnt", "cx16"}
)


def synthetic_build_env(ctx):
    import nginx_install

    return {
        "package_version": nginx_install.__version__,
        "os_id": "debian",
        "os_version_id": "13",
        "os_codename": "trixie",
        "dpkg_arch": "amd64",
        "machine": "x86_64",
        "glibc_version": "glibc 2.41",
        "compiler": "cc (Synthetic) 14.2.0",
        "target_cpu": ctx.cfg.core.effective_target_cpu,
        "required_cpu_features": ["sse", "sse2"],
        "configure_cpu_shim": False,
        "configure_cpu_missing": [],
    }


def synthetic_host_facts():
    from nginx_install.buildenv import HostFacts

    return HostFacts(
        os_id="debian",
        os_version_id="13",
        dpkg_arch="amd64",
        machine="x86_64",
        cpu_flags=SYNTHETIC_CPU_FLAGS,
    )


@pytest.fixture(autouse=True)
def _stub_collect_build_env(request, monkeypatch):
    if request.node.get_closest_marker("real_buildenv"):
        return
    monkeypatch.setattr("nginx_install.cli.collect_build_env", synthetic_build_env)


@pytest.fixture(autouse=True)
def _stub_current_host_facts(request, monkeypatch):
    # Never read the real /proc/cpuinfo or run dpkg.
    if request.node.get_closest_marker("real_buildenv"):
        return
    monkeypatch.setattr(
        "nginx_install.buildenv.current_host_facts", lambda **kwargs: synthetic_host_facts()
    )
