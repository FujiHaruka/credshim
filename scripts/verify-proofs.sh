#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

version=0.2026.12.20.7c69201
toolchain=1.100.1

trusted=$(grep -rnE '\b(assume|admit)\s*\(|assume_specification|external|verifier::(truncate|rlimit|spinoff)|exec_allows_no_decreases|verus_keep_ghost_body' crates/verified/src || [[ $? == 1 ]])
if [[ -n "$trusted" ]]; then
  printf 'the proofs may not take anything on trust:\n%s\n' "$trusted" >&2
  exit 1
fi

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) platform=x86-linux sum=eadaef1792343e7bb8c220d63411d228d898085f5a66bca79e15754cf443b365 ;;
  Linux-aarch64) platform=arm64-linux sum=56a7e8e065e86b8fb0532f5543c7290061f8c86b0788d15df8b6a8b1f22bb8aa ;;
  Darwin-arm64) platform=arm64-macos sum=2b4d17369c8e8e19d20455cda8ac057685c0f0735483ea964f99f4c7ba56627c ;;
  *) echo "no pinned Verus for $(uname -sm)" >&2; exit 1 ;;
esac

home="$PWD/target/verus/$version"
if [[ ! -x "$home/verus-$platform/cargo-verus" ]]; then
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  curl -fsSL -o "$work/verus.zip" "https://github.com/verus-lang/verus/releases/download/release/$version/verus-$version-$platform.zip"
  if command -v sha256sum > /dev/null; then
    echo "$sum  $work/verus.zip" | sha256sum -c - > /dev/null
  else
    echo "$sum  $work/verus.zip" | shasum -a 256 -c - > /dev/null
  fi
  mkdir -p "$home"
  unzip -q "$work/verus.zip" -d "$home"
fi

rustup toolchain list | grep -q "^$toolchain-" ||
  rustup toolchain install "$toolchain" --profile minimal -c rustc-dev -c llvm-tools -c rustfmt

PATH="$home/verus-$platform:$PATH" CARGO_TARGET_DIR="$PWD/target/verus/build" \
  cargo verus verify --locked -p credshim-verified "$@"
