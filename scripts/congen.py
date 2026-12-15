from __future__ import annotations

import argparse
from pathlib import Path
from typing import Sequence

import yaml

from nginx_install.config import Config, config_error_summary
from nginx_install.installers import GeneralGitInstaller
from nginx_install.utils import write_private_yaml


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser("ConGen", description="Generate test config")
    parser.add_argument("output", type=str, help="Output file")
    parser.add_argument(
        "mods",
        type=str,
        nargs="*",
        help="What modules to enable (by classname), use `all` to enable all modules",
    )
    parser.add_argument(
        "-c",
        "--config",
        type=str,
        help="Path to source config file",
        default=None,
    )
    parser.add_argument(
        "-v",
        "--version",
        type=str,
        help="Version spec of the nginx to install",
        default=None,
    )
    parser.add_argument(
        "--dynamic",
        action="store_true",
        help="Enable dynamic modules",
    )
    parser.add_argument(
        "--flavor",
        type=str,
        choices=["vanilla", "openresty"],
        default=None,
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    path = Path(args.output)
    mods = [m.strip().lower() for m in args.mods]

    if args.config is not None:
        try:
            loaded = yaml.safe_load(Path(args.config).read_text(encoding="utf-8"))
            cfg = Config.model_validate(loaded if loaded is not None else {})
        except Exception as exc:
            parser.error(
                f"Invalid configuration in {args.config}: {config_error_summary(exc)}"
            )
    else:
        cfg = Config()

    cfg.logging.console = True
    cfg.logging.level = "DEBUG"

    if args.version is not None:
        cfg.core.nginx_version = args.version
    elif args.config is None:
        cfg.core.nginx_version = "mainline"

    if args.flavor is not None:
        cfg.core.flavor = args.flavor
    elif args.config is None:
        cfg.core.flavor = "vanilla"

    for installer in cfg.installers:
        classname = installer.classname.lower()
        short_name = classname.removesuffix("installer")
        if (
            "all" in mods
            or classname in mods
            or short_name in mods
            or (hasattr(installer, "name") and str(installer.name).lower() in mods)
        ):
            if isinstance(installer, GeneralGitInstaller):
                installer.enabled = bool(installer.url)
            else:
                installer.enabled = True
        if hasattr(installer, "dynamic"):
            setattr(installer, "dynamic", args.dynamic)

    write_private_yaml(path, cfg, replace=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
