#!/usr/bin/env bash
set -euo pipefail

# easyli local build & system-wide installer
# License: GNU GPLv3

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${PREFIX:-/usr/local}"
LIBDIR="${PREFIX}/lib/easyli"
BINDIR="${PREFIX}/bin"

echo "[easyli] Checking build dependencies..."
for cmd in python3 cargo go; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "[!] Missing build dependency: $cmd"
    echo "    Install with: sudo apt update && sudo apt install -y python3 cargo golang-go binutils"
    exit 1
  fi
done

cd "$ROOT_DIR"
make build

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  echo "[easyli] Root privileges required to install into ${BINDIR} & Applications menu."
  sudo PREFIX="$PREFIX" make install
else
  make install
fi

if ! command -v tte >/dev/null 2>&1; then
  if [ -t 0 ]; then
    echo ""
    printf "[easyli] Optional: 'tte' (terminaltexteffects) adds 37 startup banner effects.\n"
    printf "         Install 'tte' now? (If skipped, built-in animations still work; install anytime in [25]) [y/N]: "
    read -r install_tte_ans || install_tte_ans="n"
    case "${install_tte_ans}" in
      y|Y|yes|YES)
        echo "[easyli] Installing terminaltexteffects..."
        if apt-cache show python3-terminaltexteffects >/dev/null 2>&1; then
          sudo apt-get update -qq && sudo apt-get install -y python3-terminaltexteffects || true
        elif command -v pipx >/dev/null 2>&1; then
          pipx install terminaltexteffects || python3 -m pip install --break-system-packages terminaltexteffects || true
        else
          python3 -m pip install --break-system-packages terminaltexteffects || python3 -m pip install --user terminaltexteffects || true
        fi
        ;;
      *)
        echo "[easyli] Skipped 'tte'. Built-in animations are active, and 'terminaltexteffects' is available in [25] Install Essential Tools."
        ;;
    esac
  else
    echo "[easyli] Optional 'tte' not detected; built-in banner animations active (install later via [25] Install Essential Tools)."
  fi
fi

echo "[easyli] Done! Launch via 'easyli' in terminal or from your Applications menu."
