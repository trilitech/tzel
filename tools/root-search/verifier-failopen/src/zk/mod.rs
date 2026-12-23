//! The zk mode's public parts (`doc/zk-mode.md`): its Fiat-Shamir IV, its stack, and the randomness stream its
//! prover draws from.
//!
//! A zk-mode proof is the plain protocol over a hiding commitment (every level-0 lane padded past its power of two, the
//! data moved around uniform lanes, the key vector in a block of its own), with the reductions' scalars under
//! one-time pads whose keys the same stack commits, an outer proof ([`outer`]) that the verifier's checks on the
//! padded values hold, and the stack's one opening in the clear.

pub mod guest;
pub mod outer;
pub mod record;
pub mod spartan;

use crate::hash::{Digest, STATE_LANES, keccak_f, keccak_hash};
use crate::layout::{MAX_STACKED_LOG, MIN_STACKED_LOG};
use crate::whir::{INITIAL_FOLDING_FACTOR, whir_zk_queries};

/// The tag a zk-mode proof's Fiat-Shamir IV hashes before the program's, so that no challenge of one mode is one of
/// the other.
pub const ZK_TAG: &[u8] = b"leanvm-zk-v1";

/// The zk-mode Fiat-Shamir IV of a program whose plain IV is `iv`: `Keccak-256(ZK_TAG || iv)`.
pub fn zk_fiat_shamir_iv(iv: &[u8; 32]) -> [u8; 32] {
    keccak_hash(&[ZK_TAG, iv].concat()).0
}

/// The words of a zk-mode level-0 leaf's salt, uniform and drawn by the prover (`doc/zk-mode.md`, "Commit"): an
/// unopened leaf keeps 256 bits of min-entropy whatever the rest of the proof reveals.
pub const SALT_WORDS: usize = 4;

/// The zk stack's uniform lanes, in the order their words are drawn: lanes `0..4`, then one lane in each of the last
/// four quads. The opening runs in the clear, so these lanes, under the group claim's weight (one point per lane),
/// must mask its level-0 messages: their fold weights span `E` over `K`, so they mask the folded message, and spread
/// over both halves of every round, so their kernel reaches the tables', `mu`'s and `y_0`'s on all lanes'
/// (`doc/zk-mode.md`, Lemma K').
pub const UNIFORM_LANES: [usize; 8] = [0, 1, 2, 3, 51, 55, 59, 63];

/// The `K` words of a key-vector entry, an `E` element: its three limbs, the low one first.
pub const WORDS_PER_ENTRY: usize = 3;

/// A zk stack commits every level-0 lane: its last uniform lane is the last lane.
pub const ZK_LANES: usize = 1 << INITIAL_FOLDING_FACTOR;

/// A zk-mode stack (`doc/zk-mode.md`, "The zk layout"): the plain stack's data, its lanes moved to the lanes the
/// uniform ones leave free, the key vector in a block of its own, and the [`UNIFORM_LANES`]. Every lane is committed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZkStack {
    pub stack_log: usize,
    /// Where each lane of the plain stack's words, cut into this stack's lanes, sits.
    pub lane_map: Vec<usize>,
    /// The key block's first word: the key words from there, zero to the end of its block.
    pub keys_offset: usize,
}

impl ZkStack {
    /// The lanes the commitment encodes: all of them.
    pub fn lanes(&self) -> usize {
        ZK_LANES
    }

    /// The uniform lanes, in the order their words are drawn.
    pub fn random_lanes(&self) -> Vec<usize> {
        UNIFORM_LANES.to_vec()
    }

    /// `log2` of a lane's words.
    pub fn lane_vars(&self) -> usize {
        self.stack_log - INITIAL_FOLDING_FACTOR
    }

    /// Where the plain stack's word `offset` sits: its lane moved, its place in the lane kept. A block of the plain
    /// layout stays whole and aligned: a block smaller than a lane moves with its lane, a larger one is a run of
    /// lanes moved to an aligned run.
    pub fn physical(&self, offset: u64) -> u64 {
        let vars = self.lane_vars();
        ((self.lane_map[(offset >> vars) as usize] as u64) << vars) | (offset & ((1 << vars) - 1))
    }
}

/// The lanes of a zk stack of `2^lane_vars`-word lanes for the plain stack's blocks of `2^log` words (`block_logs`)
/// and `key_words` key words: each lane the plain stack's words fill, and the key block's first lane. The blocks of
/// a lane or more, then the key block, largest first, take the lowest aligned run of free lanes; then each plain lane
/// of smaller blocks the lowest free lane. `None` when they do not fit.
fn place_lanes(block_logs: &[usize], lane_vars: usize, key_words: usize) -> Option<(Vec<usize>, usize)> {
    let placed: u64 = block_logs.iter().map(|&log| 1u64 << log).sum();
    let lanes = placed.div_ceil(1 << lane_vars) as usize;
    let mut free = [true; ZK_LANES];
    for lane in UNIFORM_LANES {
        free[lane] = false;
    }
    // A run of `2^log` lanes at the lowest aligned start whose lanes are free.
    let mut take = |size: usize| -> Option<usize> {
        if size > ZK_LANES {
            return None;
        }
        let start = (0..ZK_LANES)
            .step_by(size)
            .find(|&start| free[start..start + size].iter().all(|&f| f))?;
        free[start..start + size].fill(false);
        Some(start)
    };
    // The plain blocks lie largest first from 0 (`stack_offsets`): those of a lane or more are aligned runs at the
    // front, in that order.
    let mut big: Vec<usize> = block_logs.iter().copied().filter(|&log| log >= lane_vars).collect();
    big.sort_by_key(|&log| std::cmp::Reverse(log));
    let key_lanes = key_words.div_ceil(1 << lane_vars).max(1).next_power_of_two();
    let mut lane_map = Vec::with_capacity(lanes);
    let mut keys = None;
    for log in big {
        let size = 1usize << (log - lane_vars);
        if keys.is_none() && key_lanes > size {
            keys = Some(take(key_lanes)?);
        }
        let start = take(size)?;
        lane_map.extend(start..start + size);
    }
    let keys = match keys {
        Some(keys) => keys,
        None => take(key_lanes)?,
    };
    while lane_map.len() < lanes {
        lane_map.push(take(1)?);
    }
    Some((lane_map, keys << lane_vars))
}

/// The zk-mode stack of a plain layout whose stacked blocks are `2^log` words each (`block_logs`), of
/// `2^stack_log` words, with a key vector of `key_words` words: the least stack of at least that size and
/// `MIN_STACKED_LOG` whose free lanes hold the plain lanes and the key block, with a zk query table at
/// `log_inv_rate` (`doc/zk-mode.md`, "The zk layout"). `None` when no stack in the window has both.
pub fn zk_stack(block_logs: &[usize], stack_log: usize, key_words: usize, log_inv_rate: usize) -> Option<ZkStack> {
    (stack_log.max(MIN_STACKED_LOG)..=MAX_STACKED_LOG).find_map(|log| {
        whir_zk_queries(log, log_inv_rate)?;
        let (lane_map, keys_offset) = place_lanes(block_logs, log - INITIAL_FOLDING_FACTOR, key_words)?;
        Some(ZkStack {
            stack_log: log,
            lane_map,
            keys_offset,
        })
    })
}

/// The source of a zk-mode prover's randomness: uniform 64-bit words, each one `K` element. The prover draws in the
/// order `doc/zk-mode.md` gives ("The randomness"), on one thread.
pub trait ZkRandomness {
    fn next_word(&mut self) -> u64;
}

/// The tag word of [`ZkStream`]'s blocks: the bytes `"leanvmzk"`, little-endian.
const STREAM_TAG: u64 = u64::from_le_bytes(*b"leanvmzk");
/// Words a block of [`ZkStream`] gives: the duplex rate's lanes.
const STREAM_BLOCK: usize = 16;

/// A counter-mode Keccak stream from a 32-byte seed: block `b` is lanes 0 to 15 of Keccak-f\[1600\] applied to the
/// state `[s_0, s_1, s_2, s_3, b, STREAM_TAG, 0, ...]`, `s_i` the seed's words, little-endian. The seed must be secret
/// and serve one proof.
#[derive(Clone, Debug)]
pub struct ZkStream {
    seed: [u64; 4],
    block: u64,
    words: [u64; STREAM_BLOCK],
    used: usize,
}

impl ZkStream {
    pub fn new(seed: [u8; 32]) -> Self {
        Self {
            seed: Digest(seed).words(),
            block: 0,
            words: [0; STREAM_BLOCK],
            used: STREAM_BLOCK,
        }
    }
}

impl ZkRandomness for ZkStream {
    fn next_word(&mut self) -> u64 {
        if self.used == STREAM_BLOCK {
            let mut state = [0u64; STATE_LANES];
            state[..4].copy_from_slice(&self.seed);
            state[4] = self.block;
            state[5] = STREAM_TAG;
            keccak_f(&mut state);
            self.words.copy_from_slice(&state[..STREAM_BLOCK]);
            self.block += 1;
            self.used = 0;
        }
        self.used += 1;
        self.words[self.used - 1]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Block `b` is the permutation of its own state, and the words come out in order across blocks.
    #[test]
    fn stream_is_the_counter_mode_permutation() {
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        let mut stream = ZkStream::new(seed);
        let words: Vec<u64> = (0..40).map(|_| stream.next_word()).collect();
        for b in 0..3u64 {
            let mut state = [0u64; STATE_LANES];
            for (lane, chunk) in state.iter_mut().zip(seed.as_chunks::<8>().0) {
                *lane = u64::from_le_bytes(*chunk);
            }
            state[4] = b;
            state[5] = u64::from_le_bytes(*b"leanvmzk");
            keccak_f(&mut state);
            let at = 16 * b as usize;
            let n = (40 - at).min(16);
            assert_eq!(&words[at..at + n], &state[..n], "block {b}");
        }
    }

    /// The plain stack's lanes and the key block take the lanes the uniform ones leave free, each block whole and
    /// aligned, at the least stack where they fit; a block of half the stack never fits beside the uniform lanes.
    #[test]
    fn zk_stack_places_the_data_around_the_uniform_lanes() {
        // Two 16-lane blocks, an 8-lane one, a one-lane one, two lanes of small blocks; keys of one lane.
        let lane_vars = 14;
        let blocks = [18, 18, 17, 12, 13, 14, 12, 12];
        let stack = zk_stack(&blocks, 20, 5000, 2).unwrap();
        assert_eq!(stack.stack_log, 20);
        assert_eq!(stack.lane_map[..16], (16..32).collect::<Vec<_>>()[..]);
        assert_eq!(stack.lane_map[16..32], (32..48).collect::<Vec<_>>()[..]);
        assert_eq!(stack.lane_map[32..40], (8..16).collect::<Vec<_>>()[..]);
        assert_eq!(stack.keys_offset, 5 << lane_vars);
        assert_eq!(stack.lane_map[40..], [4, 6, 7]);
        for lane in stack.lane_map.iter().chain([&(stack.keys_offset >> lane_vars)]) {
            assert!(!UNIFORM_LANES.contains(lane));
        }
        assert_eq!(stack.physical((33 << lane_vars) + 7), (9 << lane_vars) + 7);
        // A block of half the stack: the next stack, where it is a quarter.
        assert_eq!(zk_stack(&[19, 12], 20, 10, 2).unwrap().stack_log, 21);
        // A key vector of three lanes takes an aligned run of four.
        let keys = zk_stack(&[9], 16, 3 << 10, 2).unwrap();
        assert_eq!((keys.stack_log, keys.keys_offset), (16, 4 << 10));
        assert_eq!(keys.lane_map, [8]);
        // Rate 1/2 never takes the least stack.
        assert_eq!(
            zk_stack(&[12], MIN_STACKED_LOG, 10, 1).unwrap().stack_log,
            MIN_STACKED_LOG + 1
        );
        assert_eq!(zk_stack(&[MAX_STACKED_LOG - 1], MAX_STACKED_LOG, 10, 2), None);
        // A key vector larger than any stack, as a forged count announces.
        assert_eq!(zk_stack(&[12], 16, 1 << 40, 2), None);
    }
}
