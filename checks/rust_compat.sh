#!/bin/sh
# Check src/lib.rt with rustc and against checks/merkle_ref.py.
# This does not run Rattle. The dialect line is stripped and the rest is
# compiled and run as ordinary Rust.
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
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
}
RS
rustc "$work/dump.rs" -o "$work/dump"
"$work/dump" > "$work/rust.txt"
python3 checks/merkle_ref.py --dump > "$work/python.txt"
diff -u "$work/python.txt" "$work/rust.txt" || { echo "FAIL: Rust output differs from checks/merkle_ref.py"; exit 1; }

passed=$(sed -n 's/.*test result: ok\. \([0-9]*\) passed.*/\1/p' "$work/test_out.txt")
lines=$(wc -l < "$work/rust.txt" | tr -d ' ')
flips=$(awk '$1 == 13 && $2 == 5 { print (NF - 3) * 256 }' "$work/rust.txt")
echo "ok: $passed rustc tests passed, $flips single-bit flips of one proof rejected, $lines roots and proofs identical to checks/merkle_ref.py"
