import pytest
from pydantic import ValidationError
from nginx_install.installers import NginxInstaller


def _opt(core: NginxInstaller, prefix: str) -> list[str]:
    return [o.removeprefix(prefix) for o in core.build_options if o.startswith(prefix)]


def _cc(core: NginxInstaller) -> list[str]:
    return _opt(core, "--with-cc-opt=")[0].split()


def _ld(core: NginxInstaller) -> list[str]:
    return _opt(core, "--with-ld-opt=")[0].split()


def test_unset_target_cpu_means_native() -> None:
    core = NginxInstaller()
    assert core.target_cpu is None
    assert core.effective_target_cpu == "native"
    cc = _cc(core)
    assert cc.count("-march=native") == 1
    assert "-fPIC" not in cc and "-funroll-loops" not in cc
    assert "-march=native" not in core.cc_opts


def test_legacy_march_in_cc_opts_is_used_once() -> None:
    core = NginxInstaller(cc_opts=["-O3", "-march=ivybridge", "-mtune=generic", "-maes"])
    assert core.effective_target_cpu == "ivybridge"
    assert [t for t in _cc(core) if t.startswith("-march=")] == ["-march=ivybridge"]


def test_explicit_target_cpu_added_without_mutating_cc_opts() -> None:
    core = NginxInstaller(target_cpu="skylake-avx512", cc_opts=["-O2"])
    assert "-march=skylake-avx512" in _cc(core)
    assert core.cc_opts == ["-O2"]


def test_empty_target_cpu_is_unset() -> None:
    assert NginxInstaller(target_cpu="  ").target_cpu is None


@pytest.mark.parametrize("where", [
    {"cc_opts": ["-march=ivybridge"]},
    {"configure_opts": ["--with-cc-opt=-march=ivybridge"]},
    {"configure_opts": ["--with-zlib-opt=-O3 -march=ivybridge"]},
    {"configure_opts": ["--with-openssl-opt=-march=ivybridge"]},
])
def test_target_cpu_conflicts_with_march_elsewhere(where: dict) -> None:
    with pytest.raises(ValidationError, match="target_cpu"):
        NginxInstaller(target_cpu="skylake-avx512", **where)


@pytest.mark.parametrize("bad", ["sky lake", "-march=x", "a;b", "x$(id)"])
def test_target_cpu_rejects_unsafe_values(bad: str) -> None:
    with pytest.raises(ValidationError):
        NginxInstaller(target_cpu=bad)


def test_lto_link_gets_codegen_flags_once() -> None:
    core = NginxInstaller(target_cpu="skylake-avx512", cc_opts=["-O3", "-flto=auto"])
    ld = _ld(core)
    assert ld.count("-march=skylake-avx512") == 1 and ld.count("-O3") == 1
    no_lto = NginxInstaller(target_cpu="skylake-avx512", cc_opts=["-O3"])
    assert not any(t.startswith("-march=") for t in _ld(no_lto))
    explicit = NginxInstaller(cc_opts=["-O2", "-march=ivybridge", "-flto"],
                              ld_opts=["-O3", "-march=ivybridge", "-flto"])
    ld3 = _ld(explicit)
    assert ld3.count("-march=ivybridge") == 1 and "-O2" not in ld3
