#!/bin/sh
# Run every check. Exits non-zero if any of them fails.
set -u
cd "$(dirname "$0")/.."
failed=0
sh checks/rust_compat.sh || failed=1
python3 checks/merkle_ref.py || failed=1
python3 -B checks/real_logs.py || failed=1
mkdir -p .scratch
python3 -B checks/test_checkpoint.py > .scratch/test_checkpoint.log 2>&1 || failed=1
cat .scratch/test_checkpoint.log
skipped=$(grep -c "\.\.\. skipped" .scratch/test_checkpoint.log)
if [ "$failed" -ne 0 ]; then
    echo "FAIL: at least one check failed"
    exit 1
fi
echo "ok: all checks passed, $skipped tests skipped"
