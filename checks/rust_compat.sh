#!/bin/sh
# Check src/lib.rt with rustc and against checks/merkle_ref.py.
# This does not run Rattle. The dialect line is stripped and the rest is
# compiled and run as ordinary Rust.
set -eu
cd "$(dirname "$0")/.."
mkdir -p .scratch
work=$(mktemp -d "$PWD/.scratch/compat.XXXXXX")
trap 'rm -rf "$work"' EXIT
sed '/^#!\[dialect(Rust)\]$/d' src/lib.rt > "$work/lib.rs"

# 1. The Python reference checks itself first.
python3 checks/merkle_ref.py

# 2. Inline tests, plus every single-bit flip of one proof.
cp "$work/lib.rs" "$work/tests.rs"
cat >> "$work/tests.rs" <<'RS'

#[cfg(test)]
mod compat {
    use super::*;

    fn leaves(n: usize) -> Vec<Vec<u8>> {
        (0..n).map(|i| format!("event {}", i).into_bytes()).collect()
    }

    #[test]
    fn every_single_bit_flip_of_one_proof_is_rejected() {
        let tree = leaves(13);
        let root = merkle_root(&tree);
        let hash = leaf_hash(&tree[5]);
        let proof = inclusion_proof(5, &tree);
        assert!(verify_inclusion(&hash, 5, 13, &proof, &root));
        let mut flips = 0usize;
        for step in 0..proof.len() {
            for byte in 0..32usize {
                for bit in 0..8u32 {
                    let mut bad = proof.clone();
                    bad[step][byte] ^= 1u8 << bit;
                    assert!(
                        !verify_inclusion(&hash, 5, 13, &bad, &root),
                        "flip of byte {} bit {} of step {} was accepted",
                        byte,
                        bit,
                        step
                    );
                    flips += 1;
                }
            }
        }
        assert_eq!(flips, 32 * 8 * proof.len());
    }
}
RS
rustc --test "$work/tests.rs" -o "$work/tests"
"$work/tests" > "$work/test_out.txt" 2>&1 || { cat "$work/test_out.txt"; exit 1; }
cat "$work/test_out.txt"

# 3. The Rust prints the same roots and proofs as the Python reference.
cp "$work/lib.rs" "$work/dump.rs"
cat >> "$work/dump.rs" <<'RS'

fn hex(bytes: &[u8]) -> String {
    let mut s = String::new();
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn main() {
    for n in 1..=64usize {
        let leaves: Vec<Vec<u8>> = (0..n).map(|i| format!("event {}", i).into_bytes()).collect();
        let root = merkle_root(&leaves);
        for m in 0..n {
            let proof = inclusion_proof(m, &leaves);
            assert!(verify_inclusion(&leaf_hash(&leaves[m]), m, n, &proof, &root));
            let mut line = format!("{} {} {}", n, m, hex(&root));
            for step in &proof {
                line.push(' ');
                line.push_str(&hex(step));
            }
            println!("{}", line);
        }
    }

    let mode = std::env::args().nth(1).unwrap_or_default();
    if mode.is_empty() {
        return;
    }
    let out_dir = std::path::PathBuf::from(mode);
    let mut consistency = String::new();
    let mut checkpoints = String::new();
    for n in 1..=64usize {
        let leaves: Vec<Vec<u8>> = (0..n).map(|i| format!("event {}", i).into_bytes()).collect();
        let new = merkle_root(&leaves);
        for m in 1..=n {
            let old = merkle_root(&leaves[..m]);
            let proof = consistency_proof(m, &leaves);
            assert!(verify_consistency(m, n, &proof, &old, &new), "{} {}", m, n);
            consistency.push_str(&format!("{} {} {} {}", m, n, hex(&old), hex(&new)));
            for step in &proof {
                consistency.push(' ');
                consistency.push_str(&hex(step));
            }
            consistency.push('\n');
        }
        let text = format_checkpoint("example.com/strongroom", n as u64, &new).unwrap();
        let parsed = parse_checkpoint(&text).unwrap();
        assert!(parsed.origin == "example.com/strongroom" && parsed.size == n as u64 && parsed.root == new);
        checkpoints.push_str(&text);
    }
    std::fs::write(out_dir.join("rust_consistency.txt"), consistency).unwrap();
    std::fs::write(out_dir.join("rust_checkpoints.txt"), checkpoints).unwrap();
}
RS
rustc "$work/dump.rs" -o "$work/dump"
"$work/dump" "$work" > "$work/rust.txt"
python3 checks/merkle_ref.py --dump > "$work/python.txt"
diff -u "$work/python.txt" "$work/rust.txt" || { echo "FAIL: Rust output differs from checks/merkle_ref.py"; exit 1; }

python3 checks/merkle_ref.py --dump-consistency > "$work/python_consistency.txt"
python3 checks/merkle_ref.py --dump-checkpoints > "$work/python_checkpoints.txt"
diff -u "$work/python_consistency.txt" "$work/rust_consistency.txt" || { echo "FAIL: consistency proofs differ"; exit 1; }
cmp "$work/python_checkpoints.txt" "$work/rust_checkpoints.txt" || { echo "FAIL: checkpoints differ"; exit 1; }
python3 checks/merkle_ref.py --check-checkpoints "$work/rust_checkpoints.txt"

passed=$(sed -n 's/.*test result: ok\. \([0-9]*\) passed.*/\1/p' "$work/test_out.txt")
lines=$(wc -l < "$work/rust.txt" | tr -d ' ')
flips=$(awk '$1 == 13 && $2 == 5 { print (NF - 3) * 256 }' "$work/rust.txt")
echo "ok: $passed rustc tests passed, $flips single-bit flips of one proof rejected, $lines roots and proofs identical to checks/merkle_ref.py"
pairs=$(wc -l < "$work/rust_consistency.txt" | tr -d ' ')
checkpoints=$(($(wc -l < "$work/rust_checkpoints.txt") / 3))
echo "ok: $pairs consistency proofs and $checkpoints checkpoints identical to checks/merkle_ref.py"
