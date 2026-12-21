import pytest
from pydantic import ValidationError
from nginx_install import cli
from nginx_install.config import Config
from nginx_install.installers import NginxInstaller
from nginx_install.workspace import WorkspaceError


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
    name = next(iter(where["configure_opts"][0].split("=")[:1])) if "configure_opts" in where else "cc_opts"
    with pytest.raises(ValidationError, match="target_cpu") as exc:
        NginxInstaller(target_cpu="skylake-avx512", **where)
    assert name in str(exc.value)


@pytest.mark.parametrize("opt", ["--with-cc-opt=-march=", "--with-zlib-opt=-march=",
                                 "--with-openssl-opt=-march="])
def test_empty_march_token_conflicts(opt: str) -> None:
    with pytest.raises(ValidationError, match="empty -march="):
        NginxInstaller(target_cpu="ivybridge", configure_opts=[opt])
    with pytest.raises(ValidationError, match="empty -march="):
        NginxInstaller(target_cpu="ivybridge", cc_opts=["-march="])


def test_effective_target_matches_emitted_order() -> None:
    core = NginxInstaller(cc_opts=["-march=native", "-flto"],
                          configure_opts=["--with-cc-opt=-march=x86-64-v2"])
    assert _cc(core).index("-march=x86-64-v2") < _cc(core).index("-march=native")
    assert core.effective_target_cpu == "native"
    assert "-march=native" in _ld(core)


def test_grouped_tokens_are_inspected_individually() -> None:
    core = NginxInstaller(cc_opts=["-O3 -flto=auto"])
    ld = _ld(core)
    assert "-march=native" in ld and "-O3" in ld
    core2 = NginxInstaller(configure_opts=["--with-ld-opt=-flto -march=x86-64-v2 -O2"],
                           cc_opts=["-O3 -march=x86-64-v2"])
    ld2 = _ld(core2)
    assert [t for t in ld2 if t.startswith("-march=")] == ["-march=x86-64-v2"]
    assert [t for t in ld2 if t.startswith("-O")] == ["-O2"]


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


def test_bundled_zlib_gets_optimisation_and_target() -> None:
    core = NginxInstaller(target_cpu="x86-64-v2", configure_opts=["--with-zlib=../modules/zlib"])
    assert _opt(core, "--with-zlib-opt=") == ["-O3 -march=x86-64-v2"]


def test_user_zlib_opt_merged_last() -> None:
    core = NginxInstaller(cc_opts=["-march=ivybridge"],
                          configure_opts=["--with-zlib-opt=-O2 -DFOO", "--with-zlib=../modules/zlib"])
    assert _opt(core, "--with-zlib-opt=") == ["-O3 -march=ivybridge -O2 -DFOO"]


def test_system_zlib_gets_no_zlib_opt() -> None:
    assert _opt(NginxInstaller(target_cpu="x86-64-v2"), "--with-zlib-opt=") == []
    passthrough = NginxInstaller(configure_opts=["--with-zlib-opt=-O2"])
    assert _opt(passthrough, "--with-zlib-opt=") == ["-O2"]


def test_bundled_openssl_gets_no_tests_and_target() -> None:
    core = NginxInstaller(target_cpu="native", configure_opts=[
        "--with-openssl-opt=enable-ktls", "--with-openssl=../deps/openssl-3.5.10"])
    assert _opt(core, "--with-openssl-opt=") == ["no-tests -march=native enable-ktls"]


def test_old_fingerprint_without_target_cpu_still_validates() -> None:
    cfg = Config()
    fp = cli._config_fingerprint(cfg)
    assert fp["target_cpu"] is None
    fp.pop("target_cpu")
    cli._check_build_compatibility({"config_fingerprint": fp}, cfg)


def test_target_cpu_change_is_a_fingerprint_mismatch() -> None:
    old = cli._config_fingerprint(Config())
    old.pop("target_cpu")
    cfg = Config()
    cfg.core.target_cpu = "skylake-avx512"
    with pytest.raises(WorkspaceError, match="target_cpu"):
        cli._check_build_compatibility({"config_fingerprint": old}, cfg)


def test_two_explicit_targets_are_a_fingerprint_mismatch() -> None:
    old_cfg = Config()
    old_cfg.core.target_cpu = "skylake-avx512"
    old = cli._config_fingerprint(old_cfg)
    cfg = Config()
    cfg.core.target_cpu = "x86-64-v2"
    with pytest.raises(WorkspaceError, match="target_cpu"):
        cli._check_build_compatibility({"config_fingerprint": old}, cfg)


# --- final review I4: one tokenizer, one effective target --------------------


@pytest.mark.parametrize(
    "where",
    [
        {"cc_opts": ["-O2 -march="]},
        {"configure_opts": ["--with-cc-opt=-march= -O2"]},
        {"configure_opts": ["--with-zlib-opt=-march="]},
        {"configure_opts": ["--with-openssl-opt=-march="]},
        {"cc_opts": ["-march=''"]},
        {"cc_opts": ['"-march="']},
    ],
)
def test_empty_march_is_refused_without_target_cpu(where: dict) -> None:
    with pytest.raises(ValidationError, match="empty -march="):
        NginxInstaller(**where)


@pytest.mark.parametrize(
    "opt", ['-march="native"', "'-march=native'", "-march='nat'ive"]
)
def test_quoted_native_is_native(opt: str) -> None:
    core = NginxInstaller(cc_opts=["-O2", opt])
    assert core.effective_target_cpu == "native"
    cfg = Config()
    cfg.installers = []
    cfg.core = core
    from nginx_install.container import ContainerConfigError, check_container_config

    with pytest.raises(ContainerConfigError, match="target_cpu"):
        check_container_config(cfg)


def test_quoted_march_is_one_target_everywhere() -> None:
    core = NginxInstaller(cc_opts=["-O2 '-march=x86-64-v3' -flto"])
    assert core.effective_target_cpu == "x86-64-v3"
    # No second -march is added, and the LTO link gets the same target.
    cc = core.build_options
    [cc_opt] = [o for o in cc if o.startswith("--with-cc-opt=")]
    assert "-march=native" not in cc_opt
    assert _ld(core).count("-march=x86-64-v3") == 1


def test_native_anywhere_is_refused_for_a_container_build() -> None:
    from nginx_install.container import ContainerConfigError, check_container_config

    cfg = Config()
    cfg.installers = []
    cfg.core = NginxInstaller(
        cc_opts=["-march=x86-64-v2"], configure_opts=["--with-zlib-opt='-march=native'"]
    )
    with pytest.raises(ContainerConfigError, match="native"):
        check_container_config(cfg)


def test_unbalanced_quotes_in_compiler_options_are_refused() -> None:
    with pytest.raises(ValidationError, match="cannot be parsed"):
        NginxInstaller(cc_opts=["-DX='a"])


# --- final review I3: the link targets the same CPU ----------------------------


@pytest.mark.parametrize(
    "where, opts",
    [
        ("ld_opts", {"ld_opts": ["-flto -march=haswell"]}),
        ("ld_opts", {"ld_opts": ["-mcpu=haswell"]}),
        ("--with-ld-opt", {"configure_opts": ["--with-ld-opt=-march=haswell"]}),
    ],
)
@pytest.mark.parametrize("target", ["x86-64-v2", None])
def test_ld_target_differing_from_the_effective_target_is_refused(
    where: str, opts: dict, target: str | None
) -> None:
    with pytest.raises(ValidationError, match=f"in {where}; remove it from there"):
        NginxInstaller(target_cpu=target, cc_opts=["-O2"], **opts)


def test_ld_target_equal_to_the_effective_target_is_allowed() -> None:
    core = NginxInstaller(target_cpu="x86-64-v2", ld_opts=["-flto", "-march=x86-64-v2"])
    assert _ld(core).count("-march=x86-64-v2") == 1
    legacy = NginxInstaller(cc_opts=["-march=ivybridge"], ld_opts=["'-march=ivybridge'"])
    assert legacy.effective_target_cpu == "ivybridge"


# --- final review I8: the migration guidance reaches the CLI ------------------


@pytest.mark.parametrize(
    "core, location",
    [
        ({"cc_opts": ["-O2", "-march=ivybridge"]}, "cc_opts"),
        ({"ld_opts": ["-march=ivybridge"]}, "ld_opts"),
        ({"configure_opts": ["--with-zlib-opt=-O3 -march=ivybridge"]}, "--with-zlib-opt"),
        ({"configure_opts": ["--with-openssl-opt=-march=ivybridge"]}, "--with-openssl-opt"),
    ],
)
async def test_target_conflicts_reach_stderr_without_values(
    tmp_path, capsys, core: dict, location: str
) -> None:
    import yaml

    cfg = Config()
    data = cfg.model_dump(mode="json")
    data["core"].update({"target_cpu": "skylake-avx512", **core})
    data["installers"] = []
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")

    rc = await cli.main(["build", str(tmp_path / "ws"), "-c", str(path), "--dry", "-q"])

    assert rc == 1
    err = capsys.readouterr().err
    assert f"in {location}; remove it from there" in err
    assert "target_cpu_conflict" in err
    assert "ivybridge" not in err and "skylake" not in err


@pytest.mark.parametrize(
    "core, message",
    [
        ({"cc_opts": ["-O2 -march="]}, "empty -march= in cc_opts"),
        ({"cc_opts": ["-DX='secret-ish"]}, "an option in cc_opts cannot be parsed"),
    ],
)
async def test_compiler_option_errors_reach_stderr_without_values(
    tmp_path, capsys, core: dict, message: str
) -> None:
    import yaml

    data = Config().model_dump(mode="json")
    data["core"].update(core)
    data["installers"] = []
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")

    assert await cli.main(["build", str(tmp_path / "ws"), "-c", str(path), "--dry", "-q"]) == 1
    err = capsys.readouterr().err
    assert message in err and "secret-ish" not in err
