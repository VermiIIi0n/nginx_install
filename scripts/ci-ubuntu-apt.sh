#!/usr/bin/env bash
set -euo pipefail

# The hosted runner's Microsoft feed can return 403 during apt-get update.
# These jobs only need Ubuntu packages. Leave APT signature checks enabled.
[[ ${GITHUB_ACTIONS:-} == true ]]
for source in /etc/apt/sources.list.d/*.{list,sources}; do
    if [[ -f "$source" ]] && grep -Fq 'packages.microsoft.com/' "$source"; then
        sudo mv -- "$source" "$source.disabled"
    fi
done
