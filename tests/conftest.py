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
