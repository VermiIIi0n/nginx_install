import pytest
import os.path
from itertools import product
from functools import partial


@pytest.fixture(params=["core", "full"])
async def conf(request):
    yield request.param


@pytest.fixture(autouse=True)
def _stub_collect_build_env(request, monkeypatch):
    if request.node.get_closest_marker("real_buildenv"):
        return
    import nginx_install

    monkeypatch.setattr(
        "nginx_install.cli.collect_build_env",
        lambda ctx: {"package_version": nginx_install.__version__},
    )


@pytest.fixture(autouse=True)
def _stub_current_host_facts(request, monkeypatch):
    # Never read the real /proc/cpuinfo or run dpkg. An unknown machine skips
    # the ELF check, and the stubbed build_env records nothing else to compare.
    if request.node.get_closest_marker("real_buildenv"):
        return
    from nginx_install.buildenv import HostFacts

    monkeypatch.setattr(
        "nginx_install.buildenv.current_host_facts",
        lambda **kwargs: HostFacts(
            os_id="", os_version_id="", dpkg_arch=None, machine="", cpu_flags=frozenset()
        ),
    )
