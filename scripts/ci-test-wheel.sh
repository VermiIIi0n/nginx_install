#!/usr/bin/env bash
set -euo pipefail

# Exercise the release wheel outside the checkout on a disposable CI host.
repo="$PWD"
work=$(mktemp -d)
bin="$work/venv/bin"
cli="$bin/nginx-install"

echo "::group::Build and smoke test the wheel"
poetry build --format wheel --output "$work/dist"
python3 -m venv "$work/venv"
"$bin/python" -m pip install -U pip
"$bin/python" -m pip install "$work"/dist/nginx_install-*.whl
cd "$work"
"$cli" --version
"$bin/python" - <<'PY'
from pathlib import Path
import sys
import nginx_install
from nginx_install.sources import get_vendor_keyring_bytes

pkg_file = Path(nginx_install.__file__).resolve()
assert pkg_file.is_relative_to(Path(sys.prefix).resolve()), pkg_file
assert pkg_file.with_name("py.typed").is_file()
for vendor in ("vanilla", "openresty", "openssl"):
    keys = get_vendor_keyring_bytes(vendor)
    assert b"BEGIN PGP PUBLIC KEY BLOCK" in keys, vendor
PY
echo "::endgroup::"

echo "::group::Install the helper and prepare the test configuration"
sudo "$cli" install-helper
test -f /usr/local/libexec/nginx_install/host.py
test "$(stat -c '%u:%g:%a' /usr/local/libexec/nginx_install/host.py)" = "0:0:644"
"$bin/python" "$repo/scripts/congen.py" config.yaml "$@"
sudo tar -xzf "$repo/scripts/GeoIP.tar.gz" -C /usr/local/share/
sudo tar -xzf "$repo/scripts/city.tar.gz" -C /usr/local/share/GeoIP/
echo "::endgroup::"

echo "::group::Dry run"
"$cli" install --dry --verbose -c "$work/config.yaml"
"$cli" uninstall --dry --verbose -c "$work/config.yaml"
echo "::endgroup::"

echo "::group::Separate build and install"
"$cli" prepare "$work/build" -c "$work/config.yaml"
"$cli" build "$work/build" -c "$work/config.yaml"
"$cli" install "$work/build" --no-build -c "$work/config.yaml"
"$cli" uninstall "$work/build" -c "$work/config.yaml"
"$cli" clean "$work/build" -c "$work/config.yaml"
echo "::endgroup::"

echo "::group::Pack and install from a bundle"
# The group above cleaned the workspace, so build it again to pack it.
"$cli" build "$work/build" -c "$work/config.yaml"
"$cli" pack "$work/build" -o "$work/bundle.tar.gz" -c "$work/config.yaml"
"$cli" install "$work/bundle.tar.gz" --no-build -c "$work/config.yaml"
"$cli" uninstall -c "$work/config.yaml"
"$cli" clean "$work/build" -c "$work/config.yaml"
echo "::endgroup::"

echo "::group::Combined build and install"
"$cli" install -c "$work/config.yaml"
"$cli" uninstall -c "$work/config.yaml"
echo "::endgroup::"
