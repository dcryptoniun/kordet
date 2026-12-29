#!/usr/bin/env bash
set -euo pipefail

echo "Checking OSS / EE directory boundary..."
if grep -rnE 'kordet-ee|kordet_ee|\.\./ee/|"/ee/' crates/ Cargo.toml; then
  echo "ERROR: Community OSS workspace references /ee/!"
  exit 1
fi
echo "OK: Zero references to /ee/ in Community OSS crates."
