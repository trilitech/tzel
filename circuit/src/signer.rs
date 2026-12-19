//! An LMS signer over the hash layer, for tests and benchmarks: one one-time key and its path. The secret chain
//! starts are derived from a seed by Keccak-256 here; how a wallet derives them is its own business.

use crate::hashes::{self, AUTH_DEPTH, LMOTS_MAX_DIGIT, LMOTS_P, LmsId, Value};

/// One LMS one-time key `q` of a tree, with the path from its leaf to the root.
#[derive(Clone)]
pub struct OneTimeKey {
    pub id: LmsId,
    pub q: u32,
    seed: Value,
    pub siblings: Vec<Value>,
    pub root: Value,
}

/// An LM-OTS signature `(C, y)` with its LMS path.
pub struct Signature {
    pub c: Value,
    pub y: Vec<Value>,
    pub digits: [u32; LMOTS_P],
}

fn derive(seed: &Value, q: u32, label: u64, i: u64) -> Value {
    hashes::hash(
        &[seed, &u64::from(q).to_le_bytes(), &i.to_le_bytes()],
        b"testPRF_",
        label,
    )
}

impl OneTimeKey {
    /// Key `q`; `siblings` are the path's siblings, bottom first (any values: they make the root).
    pub fn new(seed: Value, id: LmsId, q: u32, siblings: Vec<Value>) -> Self {
        assert!(q < 1 << AUTH_DEPTH && siblings.len() == AUTH_DEPTH);
        let x = |i: usize| derive(&seed, q, 0, i as u64);
        let z: Vec<Value> = (0..LMOTS_P)
            .map(|i| hashes::lmots_walk(&id, q, i, &x(i), 0, LMOTS_MAX_DIGIT))
            .collect();
        let k = hashes::lmots_pblc(&id, q, &z);
        let root = hashes::lms_root(&id, q, &k, &siblings);
        Self {
            id,
            q,
            seed,
            siblings,
            root,
        }
    }

    /// Sign `msg`: the first randomizer `C` whose digits meet the target sum.
    pub fn sign(&self, msg: &Value) -> Signature {
        for ctr in 0.. {
            let c = derive(&self.seed, self.q, 1, ctr);
            let digits = hashes::lmots_digits(&hashes::lmots_mesg(&self.id, self.q, &c, msg));
            if hashes::lmots_steps(&digits) != hashes::LMOTS_TARGET_SUM {
                continue;
            }
            let y = (0..LMOTS_P)
                .map(|i| {
                    let x = derive(&self.seed, self.q, 0, i as u64);
                    hashes::lmots_walk(&self.id, self.q, i, &x, 0, digits[i])
                })
                .collect();
            return Signature { c, y, digits };
        }
        unreachable!()
    }
}
