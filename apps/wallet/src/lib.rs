use clap::{Parser, Subcommand};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use tzel_services::*;
use zone::{ZoneProfile, ZoneState as _, ZoneSubmission};

mod zone;
use tzel_verifier::ProofBundle as VerifyProofBundle;

// ═══════════════════════════════════════════════════════════════════════
// Wallet file
// ═══════════════════════════════════════════════════════════════════════

const AUTH_BDS_K: usize = 2;

#[derive(Clone, Serialize, Deserialize)]
struct FeltSlot {
    present: bool,
    #[serde(with = "hex_f")]
    value: F,
}

impl FeltSlot {
    fn none() -> Self {
        Self {
            present: false,
            value: ZERO,
        }
    }

    fn some(value: F) -> Self {
        Self {
            present: true,
            value,
        }
    }

    fn take(&mut self) -> Option<F> {
        if self.present {
            self.present = false;
            Some(self.value)
        } else {
            None
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct AuthTreeNode {
    start_idx: u32,
    height: u8,
    #[serde(with = "hex_f")]
    value: F,
}

#[derive(Clone, Serialize, Deserialize, Default)]
struct RetainLevel {
    #[serde(with = "hex_f_vec")]
    nodes: Vec<F>,
    next: usize,
}

impl RetainLevel {
    fn push(&mut self, value: F) {
        self.nodes.push(value);
    }

    fn pop(&mut self) -> Option<F> {
        if self.next < self.nodes.len() {
            let value = self.nodes[self.next];
            self.next += 1;
            Some(value)
        } else {
            None
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct TreeHashState {
    target_height: u8,
    start_idx: u32,
    next_idx: u32,
    initialized: bool,
    finished: bool,
    node: FeltSlot,
    node_start_idx: u32,
    node_height: u8,
    stack: Vec<AuthTreeNode>,
}

impl TreeHashState {
    fn new(target_height: usize) -> Self {
        Self {
            target_height: target_height as u8,
            start_idx: 0,
            next_idx: 0,
            initialized: false,
            finished: false,
            node: FeltSlot::none(),
            node_start_idx: 0,
            node_height: target_height as u8,
            stack: Vec::new(),
        }
    }

    fn clear(&mut self) {
        self.initialized = false;
        self.finished = false;
        self.node = FeltSlot::none();
        self.node_start_idx = 0;
        self.node_height = self.target_height;
        self.stack.clear();
    }

    fn seed_completed(&mut self, node: &AuthTreeNode) {
        self.initialized = false;
        self.finished = true;
        self.node = FeltSlot::some(node.value);
        self.node_start_idx = node.start_idx;
        self.node_height = node.height;
        self.next_idx = node.start_idx;
        self.stack.clear();
    }

    fn start(&mut self, start_idx: u32) {
        self.start_idx = start_idx;
        self.next_idx = start_idx;
        self.initialized = true;
        self.finished = false;
        self.node = FeltSlot::none();
        self.node_start_idx = 0;
        self.node_height = self.target_height;
        self.stack.clear();
    }

    fn take_ready(&mut self) -> Option<F> {
        let value = self.node.take()?;
        self.finished = false;
        self.initialized = false;
        Some(value)
    }

    fn lowest_node_height(&self) -> Option<u8> {
        if !self.initialized || self.finished {
            return None;
        }
        Some(
            self.stack
                .iter()
                .map(|node| node.height)
                .min()
                .unwrap_or(self.target_height),
        )
    }

    fn step(&mut self, ask_j: &F, pub_seed: &F) {
        if !self.initialized || self.finished {
            return;
        }

        let mut node = AuthTreeNode {
            start_idx: self.next_idx,
            height: 0,
            value: auth_leaf_hash_with_pub_seed(ask_j, pub_seed, self.next_idx),
        };
        self.next_idx += 1;

        while let Some(top) = self.stack.last() {
            if top.height != node.height {
                break;
            }
            let left = self.stack.pop().expect("stack element must exist");
            let level = u32::from(node.height);
            let node_idx = left.start_idx >> (level + 1);
            node = AuthTreeNode {
                start_idx: left.start_idx,
                height: node.height + 1,
                value: auth_tree_node_hash(pub_seed, level, node_idx, &left.value, &node.value),
            };
        }

        if node.height == self.target_height {
            self.finished = true;
            self.node = FeltSlot::some(node.value);
            self.node_start_idx = node.start_idx;
            self.node_height = node.height;
            self.stack.clear();
        } else {
            self.stack.push(node);
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct AuthBdsState {
    next_index: u32,
    #[serde(with = "hex_f_vec")]
    auth_path: Vec<F>,
    keep: Vec<FeltSlot>,
    treehash: Vec<TreeHashState>,
    retain: Vec<RetainLevel>,
}

#[cfg(test)]
static FULL_AUTH_REBUILD_TEST_GUARD: std::sync::OnceLock<std::sync::Mutex<()>> =
    std::sync::OnceLock::new();
#[cfg(test)]
static ALLOW_FULL_AUTH_REBUILD_IN_TESTS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
fn full_auth_test_trap_enabled() -> bool {
    !ALLOW_FULL_AUTH_REBUILD_IN_TESTS.load(std::sync::atomic::Ordering::SeqCst)
}

#[cfg(not(test))]
fn full_auth_test_trap_enabled() -> bool {
    false
}

fn assert_full_auth_bds_rebuild_allowed(op: &str, depth: usize) {
    let env_trap = std::env::var_os("TZEL_TRAP_FULL_XMSS_REBUILDS").is_some()
        && std::env::var_os("TZEL_ALLOW_FULL_XMSS_REBUILD").is_none();
    let test_trap = full_auth_test_trap_enabled();
    if depth == AUTH_DEPTH && (env_trap || test_trap) {
        panic!(
            "unexpected full depth-{} LMS/BDS rebuild via {} — default tests must use fixed fixtures or small-depth helpers",
            AUTH_DEPTH, op
        );
    }
}

impl AuthBdsState {
    fn new_with_params(
        ask_j: &F,
        pub_seed: &F,
        depth: usize,
        k: usize,
    ) -> Result<(Self, F), String> {
        assert_full_auth_bds_rebuild_allowed("AuthBdsState::new_with_params", depth);
        if depth == 0 {
            return Err("LMS depth must be positive".to_string());
        }
        if k >= depth {
            return Err(format!("invalid LMS BDS k={} for depth {}", k, depth));
        }

        let auth_tree_size = 1usize << depth;
        let mut auth_path = vec![ZERO; depth];
        let keep = vec![FeltSlot::none(); depth];
        let mut treehash: Vec<TreeHashState> = (0..(depth - k)).map(TreeHashState::new).collect();
        let mut retain = vec![RetainLevel::default(); depth];
        let mut stack: Vec<AuthTreeNode> = Vec::new();

        for idx in 0..(auth_tree_size as u32) {
            let mut node = AuthTreeNode {
                start_idx: idx,
                height: 0,
                value: auth_leaf_hash_with_pub_seed(ask_j, pub_seed, idx),
            };
            if idx == 1 {
                auth_path[0] = node.value;
            }
            while matches!(stack.last(), Some(top) if top.height == node.height) {
                let h = node.height as usize;
                let node_idx = idx >> h;
                if node_idx == 1 {
                    auth_path[h] = node.value;
                } else if node_idx == 3 && h < (depth - k) {
                    treehash[h].seed_completed(&node);
                } else if node_idx >= 3
                    && (node_idx & 1) == 1
                    && h >= (depth - k)
                    && h < (depth - 1)
                {
                    retain[h].push(node.value);
                }

                let left = stack.pop().expect("stack element must exist");
                let level = u32::from(node.height);
                let parent_node_idx = left.start_idx >> (level + 1);
                node = AuthTreeNode {
                    start_idx: left.start_idx,
                    height: node.height + 1,
                    value: auth_tree_node_hash(
                        pub_seed,
                        level,
                        parent_node_idx,
                        &left.value,
                        &node.value,
                    ),
                };
            }
            stack.push(node);
        }

        let root = stack
            .pop()
            .ok_or_else(|| "LMS tree initialization produced no root".to_string())?;
        Ok((
            Self {
                next_index: 0,
                auth_path,
                keep,
                treehash,
                retain,
            },
            root.value,
        ))
    }

    fn from_index(ask_j: &F, pub_seed: &F, next_index: u32) -> Result<(Self, F), String> {
        Self::from_index_with_params(ask_j, pub_seed, next_index, AUTH_DEPTH, AUTH_BDS_K)
    }

    fn from_index_with_params(
        ask_j: &F,
        pub_seed: &F,
        next_index: u32,
        depth: usize,
        k: usize,
    ) -> Result<(Self, F), String> {
        assert_full_auth_bds_rebuild_allowed("AuthBdsState::from_index_with_params", depth);
        let auth_tree_size = 1usize << depth;
        if next_index as usize > auth_tree_size {
            return Err(format!("invalid LMS index {}", next_index));
        }
        let (mut state, root) = Self::new_with_params(ask_j, pub_seed, depth, k)?;
        for _ in 0..next_index {
            state.advance(ask_j, pub_seed)?;
        }
        Ok((state, root))
    }

    fn current_path(&self) -> &[F] {
        &self.auth_path
    }

    fn advance(&mut self, ask_j: &F, pub_seed: &F) -> Result<(), String> {
        let depth = self.auth_path.len();
        let treehash_levels = self.treehash.len();
        let auth_tree_size = 1usize << depth;
        let index = self.next_index;
        if index as usize >= auth_tree_size {
            return Err("LMS keys exhausted".to_string());
        }
        if index as usize == auth_tree_size - 1 {
            self.next_index += 1;
            self.auth_path.clear();
            return Ok(());
        }

        let tau = index.trailing_ones() as usize;
        if tau < depth - 1 && ((index >> (tau + 1)) & 1) == 0 {
            self.keep[tau] = FeltSlot::some(self.auth_path[tau]);
        }

        if tau == 0 {
            self.auth_path[0] = auth_leaf_hash_with_pub_seed(ask_j, pub_seed, index);
        } else {
            let left = self.auth_path[tau - 1];
            let right = self.keep[tau - 1]
                .take()
                .ok_or_else(|| format!("missing BDS keep node at level {}", tau - 1))?;
            let parent_start = index + 1 - (1u32 << tau);
            self.auth_path[tau] = auth_tree_node_hash(
                pub_seed,
                (tau - 1) as u32,
                parent_start >> tau,
                &left,
                &right,
            );

            for h in 0..tau {
                self.auth_path[h] = if h < treehash_levels {
                    self.treehash[h]
                        .take_ready()
                        .ok_or_else(|| format!("missing BDS treehash node at level {}", h))?
                } else {
                    self.retain[h]
                        .pop()
                        .ok_or_else(|| format!("missing BDS retain node at level {}", h))?
                };
            }

            for h in 0..std::cmp::min(tau, treehash_levels) {
                let start_idx = index + 1 + (3u32 << h);
                if (start_idx as usize) < auth_tree_size {
                    self.treehash[h].start(start_idx);
                } else {
                    self.treehash[h].clear();
                }
            }
        }

        self.next_index += 1;
        for _ in 0..treehash_levels.div_ceil(2) {
            let mut best_idx = None;
            let mut best_height = u8::MAX;
            let mut best_start = u32::MAX;

            for (idx, instance) in self.treehash.iter().enumerate() {
                let Some(height) = instance.lowest_node_height() else {
                    continue;
                };
                if height < best_height
                    || (height == best_height && instance.start_idx < best_start)
                {
                    best_idx = Some(idx);
                    best_height = height;
                    best_start = instance.start_idx;
                }
            }

            let Some(best_idx) = best_idx else {
                break;
            };
            self.treehash[best_idx].step(ask_j, pub_seed);
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct WalletAddressState {
    index: u32,
    #[serde(with = "hex_f")]
    d_j: F,
    #[serde(with = "hex_f")]
    auth_root: F,
    #[serde(with = "hex_f")]
    auth_pub_seed: F,
    #[serde(with = "hex_f")]
    nk_tag: F,
    bds: AuthBdsState,
}

impl WalletAddressState {
    fn payment_address(&self, ek_v: &Ek, ek_d: &Ek) -> PaymentAddress {
        PaymentAddress {
            d_j: self.d_j,
            auth_root: self.auth_root,
            auth_pub_seed: self.auth_pub_seed,
            nk_tag: self.nk_tag,
            ek_v: ek_v.to_bytes().to_vec(),
            ek_d: ek_d.to_bytes().to_vec(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct WalletFile {
    #[serde(with = "hex_f")]
    master_sk: F,
    #[serde(default)]
    addresses: Vec<WalletAddressState>,
    addr_counter: u32,
    notes: Vec<Note>,
    scanned: usize,
    #[serde(default)]
    ots_key_indices: std::collections::HashMap<u32, u32>,
    #[serde(default)]
    pending_spends: Vec<PendingSpend>,
    #[serde(default)]
    pending_deposits: Vec<PendingDeposit>,
    /// Monotonic counter feeding `derive_deposit_blind`. Each new bridge
    /// deposit increments it so distinct pools have distinct blinds even
    /// when they share an address index.
    #[serde(default)]
    deposit_nonce: u64,
}

#[derive(Serialize, Deserialize)]
struct WalletAuthFloor {
    #[serde(with = "hex_f")]
    wallet_fingerprint: F,
    addr_counter: u32,
    #[serde(default)]
    ots_key_indices: std::collections::HashMap<u32, u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct PendingSpend {
    #[serde(with = "hex_f_vec")]
    nullifiers: Vec<F>,
    description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    operation_hash: Option<String>,
}

/// A pending L1 bridge deposit pool. Each pool is keyed by
/// `pubkey_hash = H(auth_domain, auth_root, auth_pub_seed, blind)` and
/// the kernel maintains a per-pool aggregated balance. Multiple L1 tickets
/// to the same `deposit:<hex(pubkey_hash)>` recipient just add to that
/// balance (top-up). Shield decrements the balance by `v + fee +
/// producer_fee`; the user picks `v, fee, producer_fee` at shield time and
/// signs the request with one of the recipient's auth-tree LM-OTS keys.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingDeposit {
    /// L2 asset_id this deposit was made under. Defaults to ASSET_TEZ
    /// so wallet fixtures from before multi-asset land parse cleanly.
    #[serde(with = "hex_f", default)]
    asset_id: F,
    /// Deposit pool key. The L1 recipient string is
    /// `deposit:<hex(pubkey_hash)>`.
    #[serde(with = "hex_f")]
    pubkey_hash: F,
    /// Per-deposit blind — the entropy that distinguishes this pool from
    /// other pools the same auth tree might own. Persisted so the wallet
    /// can re-derive `pubkey_hash` and prove ownership at shield time.
    #[serde(with = "hex_f")]
    blind: F,
    /// Wallet's address index whose auth tree owns this pool. Used to look
    /// up auth_root/auth_pub_seed/nk_spend at shield time.
    address_index: u32,
    /// auth_domain at deposit time. Persisted so we can reproduce the
    /// pubkey_hash exactly even if the kernel's auth_domain were ever
    /// inspected post-rotation. (auth_domain is frozen, so this is
    /// belt-and-braces.)
    #[serde(with = "hex_f")]
    auth_domain: F,
    /// Total mutez sent in this wallet's L1 ticket(s) to the pool. The
    /// kernel's actual balance can exceed this if other parties (e.g.,
    /// dust-attackers, or the user issuing top-ups) deposited to the same
    /// pool; sync reads the kernel-side authoritative balance.
    amount: u64,
    operation_hash: Option<String>,
    /// `Some(client_cm)` once the wallet has submitted a shield request
    /// against this pool. The kernel's balance entry will read empty
    /// once the shield lands; this flag lets reporting code distinguish
    /// "drained by us" from "never credited yet". Cleared by sync /
    /// pruning once the recipient note has been observed in the rollup
    /// tree.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "hex_f_option"
    )]
    shielded_cm: Option<F>,
}

const WATCH_WALLET_VERSION: u16 = 1;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct WatchAddressRecord {
    index: u32,
    #[serde(with = "hex_f")]
    d_j: F,
    #[serde(with = "hex_f")]
    auth_root: F,
    #[serde(with = "hex_f")]
    auth_pub_seed: F,
    #[serde(with = "hex_f")]
    nk_tag: F,
}

impl From<&WalletAddressState> for WatchAddressRecord {
    fn from(value: &WalletAddressState) -> Self {
        Self {
            index: value.index,
            d_j: value.d_j,
            auth_root: value.auth_root,
            auth_pub_seed: value.auth_pub_seed,
            nk_tag: value.nk_tag,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "snake_case")]
enum WatchKeyMaterial {
    Detect {
        version: u16,
        #[serde(with = "hex_f")]
        detect_root: F,
        addr_count: u32,
    },
    View {
        version: u16,
        #[serde(with = "hex_f")]
        incoming_seed: F,
        addresses: Vec<WatchAddressRecord>,
    },
    Outgoing {
        version: u16,
        #[serde(with = "hex_f")]
        outgoing_seed: F,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct DetectedNoteRecord {
    index: usize,
    addr_index: u32,
    #[serde(with = "hex_f")]
    cm: F,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct ViewedNoteRecord {
    index: usize,
    addr_index: u32,
    #[serde(with = "hex_f")]
    cm: F,
    value: u64,
    #[serde(default, with = "hex_bytes")]
    memo: Vec<u8>,
    /// Asset class of the recovered note. Defaults to `ASSET_TEZ` so
    /// records written by the pre-multiasset wallet deserialize
    /// cleanly. The multiasset recovery path now iterates the
    /// candidate registry and records whichever asset_id matched the
    /// on-chain `cm` — without this field a view watcher would have
    /// no way to label FA2 receipts.
    #[serde(default = "default_asset_tez", with = "hex_f")]
    asset_id: F,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct OutgoingNoteRecord {
    index: usize,
    role: String,
    value: u64,
    #[serde(with = "hex_f")]
    cm: F,
    #[serde(with = "hex_f")]
    rseed: F,
    #[serde(with = "hex_f")]
    d_j: F,
    #[serde(with = "hex_f")]
    auth_root: F,
    #[serde(with = "hex_f")]
    auth_pub_seed: F,
    #[serde(with = "hex_f")]
    nk_tag: F,
    /// Asset class of the recovered note. See `ViewedNoteRecord` for
    /// the rationale.
    #[serde(default = "default_asset_tez", with = "hex_f")]
    asset_id: F,
}

fn default_asset_tez() -> F {
    ASSET_TEZ
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "snake_case")]
enum WatchWalletFile {
    Detect {
        version: u16,
        #[serde(with = "hex_f")]
        detect_root: F,
        addr_count: u32,
        scanned: usize,
        matches: Vec<DetectedNoteRecord>,
    },
    View {
        version: u16,
        #[serde(with = "hex_f")]
        incoming_seed: F,
        addresses: Vec<WatchAddressRecord>,
        scanned: usize,
        notes: Vec<ViewedNoteRecord>,
    },
    Outgoing {
        version: u16,
        #[serde(with = "hex_f")]
        outgoing_seed: F,
        scanned: usize,
        notes: Vec<OutgoingNoteRecord>,
    },
}

#[derive(Clone, Debug, Serialize)]
pub struct WatchWalletStatus {
    mode: &'static str,
    scanned: usize,
    tracked: usize,
    incoming_total: u128,
    outgoing_total: u128,
    spend_status: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    matches: Vec<DetectedNoteRecord>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    notes: Vec<ViewedNoteRecord>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    outgoing_notes: Vec<OutgoingNoteRecord>,
}

/// Per-scan trial decryption state: see `WalletFile::note_scanner`.
struct NoteScanner<'a> {
    wallet: &'a WalletFile,
    acc: Account,
    keys: Vec<(&'a WalletAddressState, Dk, Dk)>,
}

impl NoteScanner<'_> {
    fn try_recover(&self, nm: &NoteMemo) -> Option<Note> {
        for (addr, dk_v, dk_d) in &self.keys {
            if !detect(&nm.enc, dk_d) {
                continue;
            }
            let Some((v, rseed, _memo)) = decrypt_memo(&nm.enc, dk_v) else {
                continue;
            };
            if let Some(note) = self
                .wallet
                .recover_note_for_address(&self.acc, addr, v, rseed, nm.cm, nm.index)
            {
                return Some(note);
            }
        }
        None
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct WatchSyncSummary {
    found: usize,
    next_cursor: usize,
}

impl WalletFile {
    fn account(&self) -> Account {
        derive_account(&self.master_sk)
    }

    fn derive_address_state(
        &self,
        j: u32,
        next_ots_index: u32,
    ) -> Result<WalletAddressState, String> {
        #[cfg(test)]
        panic!(
            "unexpected LMS address derivation for j={} next_ots_index={} — default tests must use fixed prederived wallet/address fixtures",
            j, next_ots_index
        );

        #[cfg(not(test))]
        let acc = self.account();
        #[cfg(not(test))]
        let d_j = derive_address(&acc.incoming_seed, j);
        #[cfg(not(test))]
        let ask_j = derive_ask(&acc.ask_base, j);
        #[cfg(not(test))]
        let auth_pub_seed = derive_auth_pub_seed(&ask_j);
        #[cfg(not(test))]
        let (bds, auth_root) = AuthBdsState::from_index(&ask_j, &auth_pub_seed, next_ots_index)?;
        #[cfg(not(test))]
        let nk_spend = derive_nk_spend(&acc.nk, &d_j);
        #[cfg(not(test))]
        let nk_tag = derive_nk_tag(&nk_spend);

        #[cfg(not(test))]
        Ok(WalletAddressState {
            index: j,
            d_j,
            auth_root,
            auth_pub_seed,
            nk_tag,
            bds,
        })
    }

    fn materialize_addresses(&mut self) -> Result<(), String> {
        let existing = self.addresses.len() as u32;
        for j in existing..self.addr_counter {
            let next_ots_index = *self.ots_key_indices.get(&j).unwrap_or(&0);
            self.addresses
                .push(self.derive_address_state(j, next_ots_index)?);
        }
        for addr in &self.addresses {
            // Signing reads `bds.next_index`; a recorded index that disagrees
            // means the file was edited or partially restored, and the floor
            // check may have passed on the wrong one. Refuse rather than
            // risk reusing a one-time key.
            if let Some(&recorded) = self.ots_key_indices.get(&addr.index) {
                if recorded != addr.bds.next_index {
                    return Err(format!(
                        "wallet is inconsistent: address {} LMS state is at key {} but ots_key_indices records {}",
                        addr.index, addr.bds.next_index, recorded
                    ));
                }
            }
            self.ots_key_indices.insert(addr.index, addr.bds.next_index);
        }
        Ok(())
    }

    #[cfg(test)]
    fn next_ots_key(&mut self, addr_index: u32) -> u32 {
        self.reserve_next_auth(addr_index)
            .expect("LMS keys should be available for test wallet")
            .0
    }

    /// Per-address KEM keys derived from incoming_seed + address index.
    /// Each address j gets unique (ek_v_j, dk_v_j, ek_d_j, dk_d_j) so that
    /// addresses from the same wallet are unlinkable by their public keys.
    fn kem_keys(&self, j: u32) -> (Ek, Dk, Ek, Dk) {
        let acc = self.account();
        derive_kem_keys(&acc.incoming_seed, j)
    }

    fn recover_note_for_address(
        &self,
        acc: &Account,
        addr: &WalletAddressState,
        v: u64,
        rseed: F,
        cm: F,
        index: usize,
    ) -> Option<Note> {
        let nk_sp = derive_nk_spend(&acc.nk, &addr.d_j);
        let nk_tg = derive_nk_tag(&nk_sp);
        let otag = owner_tag(&addr.auth_root, &addr.auth_pub_seed, &nk_tg);
        let rcm = derive_rcm(&rseed);
        // Multiasset: the encrypted note payload doesn't include the
        // asset_id (that would force a wire-format bump and a Cairo
        // change that re-bound mh to asset). Instead we re-derive cm
        // against each known asset and pick whichever matches.
        // The cost is O(|assets|) hashes per candidate decrypt;
        // for a single-digit list this is negligible.
        let asset_id = asset_candidates()
            .into_iter()
            .find(|asset| commit(&addr.d_j, v, asset, &rcm, &otag) == cm)?;
        Some(Note {
            nk_spend: nk_sp,
            nk_tag: nk_tg,
            auth_root: addr.auth_root,
            d_j: addr.d_j,
            v,
            rseed,
            cm,
            index,
            addr_index: addr.index,
            asset_id,
        })
    }

    /// Recover a note from the notes feed using the current per-address KEM keys.
    #[cfg(test)]
    fn try_recover_note(&self, nm: &NoteMemo) -> Option<Note> {
        self.note_scanner().try_recover(nm)
    }

    /// Derive the account and every address's decapsulation keys once, for a
    /// whole scan. Deriving them per memo cost two FrodoKEM keygens per
    /// (memo, address) on top of the decapsulation itself.
    fn note_scanner(&self) -> NoteScanner<'_> {
        let acc = self.account();
        let keys = self
            .addresses
            .iter()
            .map(|addr| {
                let (_, dk_v, _, dk_d) = derive_kem_keys(&acc.incoming_seed, addr.index);
                (addr, dk_v, dk_d)
            })
            .collect();
        NoteScanner {
            wallet: self,
            acc,
            keys,
        }
    }

    /// Generate the next address and initialize its sequential LMS auth state.
    fn next_address(&mut self) -> Result<(WalletAddressState, PaymentAddress), String> {
        let j = self.addr_counter;
        let state = if let Some(existing) = self.addresses.get(j as usize) {
            existing.clone()
        } else {
            self.derive_address_state(j, 0)?
        };
        let (ek_v, _, ek_d, _) = self.kem_keys(j);
        self.addr_counter += 1;
        if j as usize >= self.addresses.len() {
            self.addresses.push(state.clone());
        }
        let payment = state.payment_address(&ek_v, &ek_d);
        Ok((state, payment))
    }

    fn reserve_next_auth(&mut self, addr_index: u32) -> Result<(u32, F, F, Vec<F>), String> {
        let ask_base = self.account().ask_base;
        let addr = self
            .addresses
            .get_mut(addr_index as usize)
            .ok_or_else(|| format!("missing address record {}", addr_index))?;
        let ask_j = derive_ask(&ask_base, addr_index);
        let bds = &mut addr.bds;
        let key_idx = bds.next_index;
        if (key_idx as usize) >= AUTH_TREE_SIZE {
            return Err(format!(
                "LMS keys exhausted for address {} — generate a new address",
                addr_index
            ));
        }
        let path = bds.current_path().to_vec();
        let auth_root = addr.auth_root;
        let auth_pub_seed = addr.auth_pub_seed;
        bds.advance(&ask_j, &auth_pub_seed)?;
        self.ots_key_indices.insert(addr_index, bds.next_index);
        Ok((key_idx, auth_root, auth_pub_seed, path))
    }

    #[cfg(test)]
    fn balance(&self) -> u128 {
        self.notes.iter().map(|n| n.v as u128).sum()
    }

    fn tez_balance(&self) -> u128 {
        self.balance_by_asset()
            .into_iter()
            .find(|(asset, _)| *asset == ASSET_TEZ)
            .map(|(_, v)| v)
            .unwrap_or(0)
    }

    fn pending_nullifier_set(&self) -> std::collections::HashSet<F> {
        self.pending_spends
            .iter()
            .flat_map(|pending| pending.nullifiers.iter().copied())
            .collect()
    }

    fn available_balance(&self) -> u128 {
        let pending = self.pending_nullifier_set();
        self.notes
            .iter()
            .filter(|note| !pending.contains(&note_nullifier(note)))
            .map(|note| note.v as u128)
            .sum()
    }

    fn tez_available_balance(&self) -> u128 {
        self.available_balance_by_asset()
            .into_iter()
            .find(|(asset, _)| *asset == ASSET_TEZ)
            .map(|(_, v)| v)
            .unwrap_or(0)
    }

    #[cfg(test)]
    fn pending_outgoing_balance(&self) -> u128 {
        let pending = self.pending_nullifier_set();
        self.notes
            .iter()
            .filter(|note| pending.contains(&note_nullifier(note)))
            .map(|note| note.v as u128)
            .sum()
    }

    fn tez_pending_outgoing_balance(&self) -> u128 {
        self.tez_balance()
            .saturating_sub(self.tez_available_balance())
    }

    /// Per-asset breakdown of `balance()`. Keys are asset_ids
    /// (ASSET_TEZ + each FA2 the wallet has ever received). Sorted
    /// with ASSET_TEZ first, then by asset_id for stable display.
    fn balance_by_asset(&self) -> Vec<(F, u128)> {
        use std::collections::BTreeMap;
        let mut acc: BTreeMap<[u8; 32], u128> = BTreeMap::new();
        for n in &self.notes {
            *acc.entry(n.asset_id).or_insert(0) += n.v as u128;
        }
        let mut out: Vec<(F, u128)> = acc.into_iter().collect();
        // Tez first.
        out.sort_by(|a, b| match (a.0 == ASSET_TEZ, b.0 == ASSET_TEZ) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            _ => a.0.cmp(&b.0),
        });
        out
    }

    /// Per-asset breakdown of `available_balance()` (excludes notes
    /// whose nullifier sits in a pending spend).
    fn available_balance_by_asset(&self) -> Vec<(F, u128)> {
        use std::collections::BTreeMap;
        let pending = self.pending_nullifier_set();
        let mut acc: BTreeMap<[u8; 32], u128> = BTreeMap::new();
        for n in self
            .notes
            .iter()
            .filter(|n| !pending.contains(&note_nullifier(n)))
        {
            *acc.entry(n.asset_id).or_insert(0) += n.v as u128;
        }
        let mut out: Vec<(F, u128)> = acc.into_iter().collect();
        out.sort_by(|a, b| match (a.0 == ASSET_TEZ, b.0 == ASSET_TEZ) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            _ => a.0.cmp(&b.0),
        });
        out
    }

    fn register_pending_spend(
        &mut self,
        nullifiers: Vec<F>,
        description: String,
        operation_hash: Option<String>,
    ) {
        self.pending_spends.push(PendingSpend {
            nullifiers,
            description,
            operation_hash,
        });
    }

    fn wallet_auth_floor(&self) -> WalletAuthFloor {
        let mut ots_key_indices = self.ots_key_indices.clone();
        for addr in &self.addresses {
            let next_index = addr.bds.next_index;
            ots_key_indices
                .entry(addr.index)
                .and_modify(|current| *current = (*current).max(next_index))
                .or_insert(next_index);
        }
        WalletAuthFloor {
            wallet_fingerprint: hash(&self.master_sk),
            addr_counter: self.addr_counter,
            ots_key_indices,
        }
    }

    /// Select notes of `asset_id` to cover at least `amount`. Returns
    /// indices into self.notes. Largest-first packing. Only notes
    /// whose nullifier is not in a pending spend are considered.
    fn select_notes_of_asset(&self, asset_id: &F, amount: u64) -> Result<Vec<usize>, String> {
        let label = if asset_id == &ASSET_TEZ {
            "tez".to_string()
        } else {
            hex::encode(asset_id)
        };
        let pending = self.pending_nullifier_set();
        let mut indexed: Vec<(usize, u64)> = self
            .notes
            .iter()
            .enumerate()
            .filter(|(_, note)| {
                &note.asset_id == asset_id && !pending.contains(&note_nullifier(note))
            })
            .map(|(i, n)| (i, n.v))
            .collect();
        indexed.sort_by(|a, b| b.1.cmp(&a.1));
        let mut sum = 0u128;
        let mut selected = vec![];
        for (i, v) in indexed {
            selected.push(i);
            sum += v as u128;
            if sum >= amount as u128 {
                if selected.len() > 5 {
                    return Err(format!(
                        "selected {} {} notes to cover {} but the circuit caps inputs at 5 — consolidate notes first",
                        selected.len(),
                        label,
                        amount,
                    ));
                }
                return Ok(selected);
            }
        }
        let available: u128 = self
            .notes
            .iter()
            .filter(|n| &n.asset_id == asset_id && !pending.contains(&note_nullifier(n)))
            .map(|n| n.v as u128)
            .sum();
        let pending_amt: u128 = self
            .notes
            .iter()
            .filter(|n| &n.asset_id == asset_id && pending.contains(&note_nullifier(n)))
            .map(|n| n.v as u128)
            .sum();
        Err(format!(
            "insufficient {} funds: have {} available ({} pending) need {}",
            label, available, pending_amt, amount
        ))
    }

    /// Tez-only convenience for callers that haven't been generalised
    /// to multi-asset yet. New code should call `select_notes_of_asset`
    /// directly with an explicit asset_id.
    fn select_notes(&self, amount: u64) -> Result<Vec<usize>, String> {
        self.select_notes_of_asset(&ASSET_TEZ, amount)
    }
}

impl WatchKeyMaterial {
    fn from_detect_wallet(wallet: &WalletFile) -> Self {
        let detect_root = derive_detect_root(&wallet.account().incoming_seed);
        Self::Detect {
            version: WATCH_WALLET_VERSION,
            detect_root,
            addr_count: wallet.addr_counter,
        }
    }

    fn from_view_wallet(wallet: &WalletFile) -> Self {
        let addresses = wallet
            .addresses
            .iter()
            .map(WatchAddressRecord::from)
            .collect();
        Self::View {
            version: WATCH_WALLET_VERSION,
            incoming_seed: wallet.account().incoming_seed,
            addresses,
        }
    }

    fn from_outgoing_wallet(wallet: &WalletFile) -> Self {
        Self::Outgoing {
            version: WATCH_WALLET_VERSION,
            outgoing_seed: wallet.account().outgoing_seed,
        }
    }
}

impl WatchWalletFile {
    fn from_material(material: WatchKeyMaterial) -> Self {
        match material {
            WatchKeyMaterial::Detect {
                version,
                detect_root,
                addr_count,
            } => Self::Detect {
                version,
                detect_root,
                addr_count,
                scanned: 0,
                matches: Vec::new(),
            },
            WatchKeyMaterial::View {
                version,
                incoming_seed,
                addresses,
            } => Self::View {
                version,
                incoming_seed,
                addresses,
                scanned: 0,
                notes: Vec::new(),
            },
            WatchKeyMaterial::Outgoing {
                version,
                outgoing_seed,
            } => Self::Outgoing {
                version,
                outgoing_seed,
                scanned: 0,
                notes: Vec::new(),
            },
        }
    }

    fn status(&self) -> WatchWalletStatus {
        match self {
            WatchWalletFile::Detect {
                scanned, matches, ..
            } => WatchWalletStatus {
                mode: "detect",
                scanned: *scanned,
                tracked: matches.len(),
                incoming_total: 0,
                outgoing_total: 0,
                spend_status: "candidate_matches_only",
                matches: matches.clone(),
                notes: Vec::new(),
                outgoing_notes: Vec::new(),
            },
            WatchWalletFile::View { scanned, notes, .. } => WatchWalletStatus {
                mode: "view",
                scanned: *scanned,
                tracked: notes.len(),
                incoming_total: notes.iter().map(|note| note.value as u128).sum(),
                outgoing_total: 0,
                spend_status: "unavailable_without_spend_key",
                matches: Vec::new(),
                notes: notes.clone(),
                outgoing_notes: Vec::new(),
            },
            WatchWalletFile::Outgoing { scanned, notes, .. } => WatchWalletStatus {
                mode: "outgoing",
                scanned: *scanned,
                tracked: notes.len(),
                incoming_total: 0,
                outgoing_total: notes.iter().map(|note| note.value as u128).sum(),
                spend_status: "unavailable_without_spend_key",
                matches: Vec::new(),
                notes: Vec::new(),
                outgoing_notes: notes.clone(),
            },
        }
    }
}

fn detect_record_for_note(
    detect_root: &F,
    addr_count: u32,
    nm: &NoteMemo,
) -> Option<DetectedNoteRecord> {
    for addr_index in 0..addr_count {
        let (_, dk_d) = derive_kem_detect_keys_from_root(detect_root, addr_index);
        if detect(&nm.enc, &dk_d) {
            return Some(DetectedNoteRecord {
                index: nm.index,
                addr_index,
                cm: nm.cm,
            });
        }
    }
    None
}

/// Non-tez assets a note may carry, as the zone registers them
/// (`/tzel/state/asset/<id>`). A sync sets them before it scans.
static KNOWN_ASSETS: std::sync::RwLock<Vec<F>> = std::sync::RwLock::new(Vec::new());

fn set_known_assets(assets: &[F]) {
    let mut known = KNOWN_ASSETS.write().unwrap_or_else(|e| e.into_inner());
    for asset in assets {
        if *asset != ASSET_TEZ && !known.contains(asset) {
            known.push(*asset);
        }
    }
}

/// The assets tried, in order, when matching a note's commitment: the
/// note does not name its asset. ASSET_TEZ first (the overwhelmingly
/// common case), then each known asset. The full wallet
/// (`recover_note_for_address`) and the view/outgoing watch paths use
/// the same list, so a watch wallet sees the same notes.
fn asset_candidates() -> Vec<F> {
    let known = KNOWN_ASSETS.read().unwrap_or_else(|e| e.into_inner());
    let mut candidates = Vec::with_capacity(1 + known.len());
    candidates.push(ASSET_TEZ);
    candidates.extend(known.iter().copied());
    candidates
}

fn view_record_for_note(
    incoming_seed: &F,
    addresses: &[WatchAddressRecord],
    nm: &NoteMemo,
) -> Option<ViewedNoteRecord> {
    let candidates = asset_candidates();
    for addr in addresses {
        let (_, dk_v, _, dk_d) = derive_kem_keys(incoming_seed, addr.index);
        if !detect(&nm.enc, &dk_d) {
            continue;
        }
        let Some((value, rseed, memo)) = decrypt_memo(&nm.enc, &dk_v) else {
            continue;
        };
        let rcm = derive_rcm(&rseed);
        let owner = owner_tag(&addr.auth_root, &addr.auth_pub_seed, &addr.nk_tag);
        // Try each candidate asset; the first one whose commitment
        // matches the on-chain `cm` is the asset this note carries.
        let Some(asset_id) = candidates
            .iter()
            .copied()
            .find(|asset| commit(&addr.d_j, value, asset, &rcm, &owner) == nm.cm)
        else {
            continue;
        };
        return Some(ViewedNoteRecord {
            index: nm.index,
            addr_index: addr.index,
            cm: nm.cm,
            value,
            memo: trim_decrypted_memo(memo),
            asset_id,
        });
    }
    None
}

fn outgoing_record_for_note(outgoing_seed: &F, nm: &NoteMemo) -> Option<OutgoingNoteRecord> {
    let recovery = decrypt_outgoing_recovery(outgoing_seed, &nm.cm, &nm.enc.outgoing_ct)?;
    // OutgoingRecoveryPlaintext does NOT carry asset_id (changing its
    // wire format would break every pre-multiasset outgoing-recovery
    // ciphertext on chain), so iterate candidates and pick the asset
    // whose commitment recomputes to the on-chain `cm`.
    let asset_id = asset_candidates()
        .into_iter()
        .find(|asset| recovery.commitment_for_asset(asset) == nm.cm)?;
    Some(OutgoingNoteRecord {
        index: nm.index,
        role: recovery.role.as_str().into(),
        value: recovery.value,
        cm: nm.cm,
        rseed: recovery.rseed,
        d_j: recovery.d_j,
        auth_root: recovery.auth_root,
        auth_pub_seed: recovery.auth_pub_seed,
        nk_tag: recovery.nk_tag,
        asset_id,
    })
}

fn trim_decrypted_memo(mut memo: Vec<u8>) -> Vec<u8> {
    while memo.last().copied() == Some(0) {
        memo.pop();
    }
    memo
}

fn apply_watch_feed(watch: &mut WatchWalletFile, feed: &NotesFeedResp) -> WatchSyncSummary {
    let mut summary = WatchSyncSummary {
        found: 0,
        next_cursor: feed.next_cursor,
    };
    match watch {
        WatchWalletFile::Detect {
            detect_root,
            addr_count,
            scanned,
            matches,
            ..
        } => {
            let mut known: std::collections::HashSet<(usize, F)> =
                matches.iter().map(|m| (m.index, m.cm)).collect();
            for nm in &feed.notes {
                let Some(record) = detect_record_for_note(detect_root, *addr_count, nm) else {
                    continue;
                };
                if known.insert((record.index, record.cm)) {
                    matches.push(record);
                    summary.found += 1;
                }
            }
            *scanned = feed.next_cursor;
        }
        WatchWalletFile::View {
            incoming_seed,
            addresses,
            scanned,
            notes,
            ..
        } => {
            let mut known: std::collections::HashSet<(usize, F)> =
                notes.iter().map(|n| (n.index, n.cm)).collect();
            for nm in &feed.notes {
                let Some(record) = view_record_for_note(incoming_seed, addresses, nm) else {
                    continue;
                };
                if known.insert((record.index, record.cm)) {
                    notes.push(record);
                    summary.found += 1;
                }
            }
            *scanned = feed.next_cursor;
        }
        WatchWalletFile::Outgoing {
            outgoing_seed,
            scanned,
            notes,
            ..
        } => {
            let mut known: std::collections::HashSet<(usize, F)> =
                notes.iter().map(|n| (n.index, n.cm)).collect();
            for nm in &feed.notes {
                let Some(record) = outgoing_record_for_note(outgoing_seed, nm) else {
                    continue;
                };
                if known.insert((record.index, record.cm)) {
                    notes.push(record);
                    summary.found += 1;
                }
            }
            *scanned = feed.next_cursor;
        }
    }
    summary
}

fn note_nullifier(note: &Note) -> F {
    nullifier(&note.nk_spend, &note.cm, note.index as u64)
}

#[derive(Debug)]
/// Exclusive OS advisory lock (`flock`) on `<wallet>.lock`, held for as long
/// as this value lives. The kernel drops it when the process exits however it
/// exits, so there is no stale lock to recover, and no check-then-unlink
/// window in which two processes could both take it (and then sign with the
/// same one-time key index). The file itself is never removed: unlinking a
/// locked file lets a waiter lock the orphaned inode while a newcomer locks a
/// fresh one.
struct WalletLock {
    _file: std::fs::File,
}

/// The wallet's path with symlinks resolved, so the lock file and the LMS
/// floor sidecar are the same files however the wallet is named (a symlink or
/// `..` in the path would otherwise give a second lock, letting two processes
/// sign with the same one-time key index, and a second, empty floor). The
/// wallet may not exist yet (`init`), so resolve its directory then. Hard
/// links and bind mounts are not detected.
fn wallet_sidecar_base(path: &str) -> String {
    let p = Path::new(path);
    let resolved = std::fs::canonicalize(p).ok().or_else(|| {
        let name = p.file_name()?;
        let parent = match p.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        Some(std::fs::canonicalize(parent).ok()?.join(name))
    });
    match resolved {
        Some(resolved) => resolved.to_string_lossy().into_owned(),
        None => path.to_string(),
    }
}

fn wallet_lock_path(path: &str) -> PathBuf {
    PathBuf::from(format!("{}.lock", wallet_sidecar_base(path)))
}

fn wallet_auth_floor_path(path: &str) -> PathBuf {
    PathBuf::from(format!("{}.xmss-floor", wallet_sidecar_base(path)))
}

/// Cooperative-yield sentinel for `cmd_sync`. The daemon (or any other
/// concurrent caller that wants to take the wallet lock for a slow op) can
/// `touch` this file to ask an in-flight sync to stop at its next checkpoint
/// boundary. Removed by the caller once its slow op completes.
fn wallet_yield_path(path: &str) -> PathBuf {
    PathBuf::from(format!("{}.yield", path))
}

/// True iff the cooperative-yield sentinel at `path` was written by a
/// daemon process that no longer exists. A daemon that crashed after
/// `touch <wallet>.yield` but before `rm` would otherwise leave a
/// permanent sentinel — every subsequent sync would yield at its
/// first checkpoint and never make progress.
///
/// Forward-compatibility with daemons / tests that write non-PID
/// content to the sentinel: any read failure or parse failure
/// returns `Ok(false)` ("treat as live"). The legacy daemon shape
/// (and several existing tests, e.g. `std::fs::write(yield_path,
/// b"yield")`) still triggers the yield correctly. Once the daemon
/// PR catches up to writing `<pid>\n`, the recovery path activates
/// for stale sentinels without changing observed behaviour for
/// live ones.
///
/// On non-unix targets we cannot probe `/proc`, so we always say
/// "live".
#[cfg(unix)]
fn is_stale_yield_sentinel(path: &Path) -> bool {
    let content = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let pid: u32 = match content.lines().next().and_then(|l| l.trim().parse().ok()) {
        Some(p) => p,
        None => return false, // legacy / non-PID payload — treat as live
    };
    !PathBuf::from(format!("/proc/{}", pid)).exists()
}

#[cfg(not(unix))]
fn is_stale_yield_sentinel(_path: &Path) -> bool {
    false
}

fn acquire_wallet_lock(path: &str) -> Result<WalletLock, String> {
    let lock_path = wallet_lock_path(path);
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| format!("open lock file: {}", e))?;
    match file.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            return Err(format!(
                "wallet is locked by another process: {}",
                lock_path.display()
            ));
        }
        Err(std::fs::TryLockError::Error(e)) => {
            return Err(format!("lock wallet {}: {}", lock_path.display(), e));
        }
    }
    // The holder's PID, for diagnostics only: the lock is the flock, not the contents.
    file.set_len(0)
        .and_then(|()| writeln!(file, "{}", std::process::id()))
        .map_err(|e| format!("write lock file: {}", e))?;
    Ok(WalletLock { _file: file })
}

fn load_wallet(path: &str) -> Result<WalletFile, String> {
    warn_if_wallet_permissions_are_too_open(path);
    let data = std::fs::read_to_string(path).map_err(|e| format!("read wallet: {}", e))?;
    let mut wallet: WalletFile =
        serde_json::from_str(&data).map_err(|e| format!("parse wallet: {}", e))?;
    let floor = enforce_wallet_auth_floor(path, &wallet)?;
    wallet.materialize_addresses()?;
    refuse_signed_wallet_without_floor(path, &wallet, floor)?;
    Ok(wallet)
}

fn load_private_json<T: DeserializeOwned>(path: &str, label: &str) -> Result<T, String> {
    warn_if_wallet_permissions_are_too_open(path);
    let data = std::fs::read_to_string(path).map_err(|e| format!("read {}: {}", label, e))?;
    serde_json::from_str(&data).map_err(|e| format!("parse {}: {}", label, e))
}

fn save_private_json<T: Serialize>(path: &str, value: &T, label: &str) -> Result<(), String> {
    let data =
        serde_json::to_string_pretty(value).map_err(|e| format!("serialize {}: {}", label, e))?;
    let output_path = std::path::Path::new(path);
    let (tmp, mut file) = create_private_temp_file(output_path, label)?;
    file.write_all(data.as_bytes())
        .map_err(|e| format!("write {} tmp: {}", label, e))?;
    file.sync_all()
        .map_err(|e| format!("fsync {} tmp: {}", label, e))?;
    drop(file);
    std::fs::rename(&tmp, output_path).map_err(|e| format!("rename {}: {}", label, e))?;
    set_wallet_permissions(output_path)?;
    sync_parent_dir(output_path)
}

fn save_wallet(path: &str, w: &WalletFile) -> Result<(), String> {
    let data = serde_json::to_string_pretty(w).map_err(|e| format!("serialize: {}", e))?;
    // Durable write: fsync temp file, rename atomically, then fsync the parent
    // directory so one-time LM-OTS state survives crashes before submit returns.
    // Write to the resolved path: renaming onto a symlink would replace the
    // link with a regular file, splitting one wallet (and its lock and floor)
    // into two, the stale one free to reuse one-time keys.
    let resolved = wallet_sidecar_base(path);
    let wallet_path = std::path::Path::new(&resolved);
    let (tmp, mut file) = create_private_temp_file(wallet_path, "wallet")?;
    file.write_all(data.as_bytes())
        .map_err(|e| format!("write tmp: {}", e))?;
    file.sync_all().map_err(|e| format!("fsync tmp: {}", e))?;
    drop(file);
    std::fs::rename(&tmp, wallet_path).map_err(|e| format!("rename: {}", e))?;
    set_wallet_permissions(wallet_path)?;
    sync_parent_dir(wallet_path)?;
    save_wallet_auth_floor(path, &w.wallet_auth_floor())
}

fn load_watch_wallet(path: &str) -> Result<WatchWalletFile, String> {
    load_private_json(path, "watch wallet")
}

fn save_watch_wallet(path: &str, watch: &WatchWalletFile) -> Result<(), String> {
    save_private_json(path, watch, "watch wallet")
}

fn save_wallet_auth_floor(path: &str, floor: &WalletAuthFloor) -> Result<(), String> {
    let data =
        serde_json::to_string_pretty(floor).map_err(|e| format!("serialize floor: {}", e))?;
    let floor_path = wallet_auth_floor_path(path);
    let (tmp, mut file) = create_private_temp_file(&floor_path, "wallet auth floor")?;
    file.write_all(data.as_bytes())
        .map_err(|e| format!("write floor tmp: {}", e))?;
    file.sync_all()
        .map_err(|e| format!("fsync floor tmp: {}", e))?;
    drop(file);
    std::fs::rename(&tmp, &floor_path).map_err(|e| format!("rename floor: {}", e))?;
    set_wallet_permissions(&floor_path)?;
    sync_parent_dir(&floor_path)
}

/// The next LM-OTS key index the wallet would sign with for `addr_index`: the
/// materialized address's BDS state when there is one (that is what
/// `reserve_next_auth` uses), else the index the address will be derived at.
fn current_wallet_ots_floor(wallet: &WalletFile, addr_index: u32) -> u32 {
    wallet
        .addresses
        .iter()
        .find(|addr| addr.index == addr_index)
        .map(|addr| addr.bds.next_index)
        .or_else(|| wallet.ots_key_indices.get(&addr_index).copied())
        .unwrap_or(0)
}

/// The directory holding `path`. A bare file name such as `alice.wallet` has
/// the empty path as its parent, which cannot be opened, so that case (and
/// a root with no parent) maps to the current directory.
fn parent_dir_or_cwd(path: &std::path::Path) -> &std::path::Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => std::path::Path::new("."),
    }
}

fn create_private_temp_file(
    output_path: &std::path::Path,
    label: &str,
) -> Result<(PathBuf, std::fs::File), String> {
    let parent = parent_dir_or_cwd(output_path);
    let base_name = output_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("wallet");
    for attempt in 0..16u32 {
        let tmp = parent.join(format!(
            ".{}.tmp.{}.{}.{}",
            base_name,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|e| format!("system clock error: {}", e))?
                .as_nanos(),
            attempt
        ));
        match create_private_file(&tmp) {
            Ok(file) => return Ok((tmp, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("create {} tmp: {}", label, err)),
        }
    }
    Err(format!("create {} tmp: too many collisions", label))
}

/// Set to `1` to load a wallet that has signed before but has no LMS floor
/// sidecar, after checking that the wallet file is the latest copy.
const ACCEPT_MISSING_LMS_FLOOR_ENV: &str = "TZEL_WALLET_ACCEPT_MISSING_LMS_FLOOR";

/// True when some address of `wallet` has already used a one-time key.
fn wallet_has_signed(wallet: &WalletFile) -> bool {
    wallet.addresses.iter().any(|addr| addr.bds.next_index > 0)
        || wallet.ots_key_indices.values().any(|next| *next > 0)
}

/// Every save writes the floor sidecar, so a wallet that has signed but has
/// no sidecar was copied or restored without it, most often from a backup.
/// If that copy is stale, signing from it reuses LM-OTS one-time keys, and
/// two signatures under one such key let anyone forge a spend authorization.
/// Refuse unless the user confirms the copy is current.
fn refuse_signed_wallet_without_floor(
    path: &str,
    wallet: &WalletFile,
    floor: FloorStatus,
) -> Result<(), String> {
    if floor == FloorStatus::Checked {
        return Ok(());
    }
    let floor_path = wallet_auth_floor_path(path);
    if !wallet_has_signed(wallet) {
        // Nothing to roll back in this copy, but it may be an early backup of
        // a wallet that has signed since: nothing local can tell.
        if wallet.addr_counter > 0 {
            eprintln!(
                "tzel-wallet: warning — no LMS floor sidecar for this wallet at `{}`. If this \
                 file is a backup of a wallet that has signed since, signing from it reuses \
                 one-time keys; use the latest copy instead.",
                floor_path.display(),
            );
        }
        return Ok(());
    }
    if std::env::var(ACCEPT_MISSING_LMS_FLOOR_ENV).as_deref() == Ok("1") {
        eprintln!(
            "tzel-wallet: warning — no LMS floor sidecar for this wallet at `{}`; continuing \
             because {}=1. The next save writes a new floor.",
            floor_path.display(),
            ACCEPT_MISSING_LMS_FLOOR_ENV,
        );
        return Ok(());
    }
    Err(format!(
        "this wallet has signed before but has no LMS floor sidecar of its own at `{}`, so the \
         wallet may be a stale backup. Signing from a stale copy reuses one-time keys and lets \
         anyone forge a spend. If this wallet file is certainly the latest copy, rerun with \
         {}=1 once; the next save writes a new floor.",
        floor_path.display(),
        ACCEPT_MISSING_LMS_FLOOR_ENV,
    ))
}

/// Whether the wallet was checked against its own floor sidecar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FloorStatus {
    Checked,
    /// No sidecar, or one written for a different wallet.
    Missing,
}

fn enforce_wallet_auth_floor(path: &str, wallet: &WalletFile) -> Result<FloorStatus, String> {
    let floor_path = wallet_auth_floor_path(path);
    let data = match std::fs::read_to_string(&floor_path) {
        Ok(data) => data,
        // A wallet that never signed has nothing to roll back; one that has
        // is refused by `refuse_signed_wallet_without_floor` once its
        // addresses are materialized.
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(FloorStatus::Missing),
        // Unreadable is not missing: a sidecar we cannot check must not
        // turn the rollback check off.
        Err(err) => return Err(format!("read auth floor {}: {}", floor_path.display(), err)),
    };
    let floor: WalletAuthFloor =
        serde_json::from_str(&data).map_err(|e| format!("parse auth floor: {}", e))?;
    if floor.wallet_fingerprint != hash(&wallet.master_sk) {
        return Ok(FloorStatus::Missing);
    }
    if wallet.addr_counter < floor.addr_counter {
        return Err(format!(
            "wallet appears to be restored from a stale backup: addr_counter {} is behind durable LMS floor {}",
            wallet.addr_counter, floor.addr_counter
        ));
    }
    for (addr_index, required_next) in &floor.ots_key_indices {
        let current_next = current_wallet_ots_floor(wallet, *addr_index);
        if current_next < *required_next {
            return Err(format!(
                "wallet appears to be restored from a stale backup: address {} next_ots_index {} is behind durable LMS floor {}",
                addr_index, current_next, required_next
            ));
        }
    }
    Ok(FloorStatus::Checked)
}

#[cfg(unix)]
fn create_private_file(path: &std::path::Path) -> Result<std::fs::File, std::io::Error> {
    use std::os::unix::fs::OpenOptionsExt;

    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn create_private_file(path: &std::path::Path) -> Result<std::fs::File, std::io::Error> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

#[cfg(unix)]
fn set_wallet_permissions(path: &std::path::Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let perms = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(path, perms).map_err(|e| format!("chmod wallet: {}", e))
}

#[cfg(not(unix))]
fn set_wallet_permissions(_path: &std::path::Path) -> Result<(), String> {
    Ok(())
}

#[cfg(all(unix, not(test)))]
fn warn_if_wallet_permissions_are_too_open(path: &str) {
    use std::os::unix::fs::PermissionsExt;

    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        eprintln!(
            "warning: wallet file {} is not private (mode {:o}); it contains plaintext spending keys",
            path, mode
        );
    }
}

#[cfg(all(unix, test))]
fn warn_if_wallet_permissions_are_too_open(_path: &str) {}

#[cfg(not(unix))]
fn warn_if_wallet_permissions_are_too_open(_path: &str) {}

#[cfg(unix)]
fn sync_parent_dir(path: &std::path::Path) -> Result<(), String> {
    let dir = std::fs::File::open(parent_dir_or_cwd(path))
        .map_err(|e| format!("open parent dir: {}", e))?;
    dir.sync_all()
        .map_err(|e| format!("fsync parent dir: {}", e))
}

#[cfg(not(unix))]
fn sync_parent_dir(_path: &std::path::Path) -> Result<(), String> {
    Ok(())
}

fn load_address(path: &str) -> Result<PaymentAddress, String> {
    let data = std::fs::read_to_string(path).map_err(|e| format!("read address: {}", e))?;
    serde_json::from_str(&data).map_err(|e| format!("parse address: {}", e))
}

// ═══════════════════════════════════════════════════════════════════════
// HTTP helpers
// ═══════════════════════════════════════════════════════════════════════

fn post_json<Req: Serialize, Resp: for<'de> Deserialize<'de>>(
    url: &str,
    body: &Req,
) -> Result<Resp, String> {
    let resp = ureq::post(url)
        .send_json(serde_json::to_value(body).unwrap())
        .map_err(|e| format!("HTTP error: {}", e))?;
    let status = resp.status();
    if status != 200 {
        let body = resp.into_body().read_to_string().unwrap_or_default();
        return Err(format!("HTTP {}: {}", status, body));
    }
    let mut body = resp.into_body();
    body.with_config()
        .limit(HTTP_JSON_MAX_BYTES)
        .read_json()
        .map_err(|e| format!("parse response: {}", e))
}

/// Maximum bytes the wallet will read from any HTTP JSON response.
/// Bounds memory usage when fetching from an untrusted operator /
/// rollup node — without this cap, a malicious endpoint could return
/// a multi-GB body and OOM the wallet (especially the `tzel-detect`
/// daemon, which polls in a background loop). 64 MiB is well above
/// the largest legitimate feed page (which is bounded by the kernel's
/// `MAX_DAL_PAYLOAD_BYTES`) but small enough to prevent runaway
/// allocation.
const HTTP_JSON_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Attempts for an idempotent GET before giving up, and the pause before
/// each retry. Only transport failures (refused or dropped connections;
/// not timeouts, which would multiply a long wait) and gateway statuses
/// (502/503/504) are retried: they are what a
/// rollup node or operator behind a proxy returns while it restarts. Any
/// other status is a real answer and is returned at once.
const HTTP_GET_ATTEMPTS: usize = 3;
const HTTP_GET_RETRY_DELAYS_MS: [u64; HTTP_GET_ATTEMPTS - 1] = [250, 1000];
const HTTP_GET_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Generous: `get_json` also fetches feed pages of up to `HTTP_JSON_MAX_BYTES`.
const HTTP_GET_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

fn http_get_is_transient(err: &ureq::Error) -> bool {
    match err {
        ureq::Error::StatusCode(code) => matches!(code, 502 | 503 | 504),
        ureq::Error::Io(_)
        | ureq::Error::ConnectionFailed
        | ureq::Error::HostNotFound
        | ureq::Error::Protocol(_) => true,
        _ => false,
    }
}

fn http_get_error(err: &ureq::Error, attempts: usize) -> String {
    if http_get_is_transient(err) {
        format!(
            "HTTP error: {err} (node unreachable or restarting; tried {attempts} times, \
             try again later)"
        )
    } else {
        format!("HTTP error: {err}")
    }
}

/// GET with retries on transient failures. A sync issues many reads in a
/// row, and before this one dropped connection failed the whole operation.
fn http_get_retrying(
    url: &str,
    bearer_token: Option<&str>,
) -> Result<ureq::http::Response<ureq::Body>, ureq::Error> {
    let mut attempt = 0;
    loop {
        let mut req = ureq::get(url);
        if let Some(token) = bearer_token {
            req = req.header("Authorization", &format!("Bearer {}", token));
        }
        // ureq's default agent has no timeouts: a host that drops packets
        // would hold each attempt for the OS connect timeout (minutes).
        // A timeout is not retried.
        let req = req
            .config()
            .timeout_connect(Some(HTTP_GET_CONNECT_TIMEOUT))
            .timeout_global(Some(HTTP_GET_TIMEOUT))
            .build();
        match req.call() {
            Err(e) if attempt + 1 < HTTP_GET_ATTEMPTS && http_get_is_transient(&e) => {
                std::thread::sleep(std::time::Duration::from_millis(
                    HTTP_GET_RETRY_DELAYS_MS[attempt],
                ));
                attempt += 1;
            }
            other => return other,
        }
    }
}

fn get_json<Resp: for<'de> Deserialize<'de>>(url: &str) -> Result<Resp, String> {
    let resp = http_get_retrying(url, None).map_err(|e| http_get_error(&e, HTTP_GET_ATTEMPTS))?;
    let mut body = resp.into_body();
    body.with_config()
        .limit(HTTP_JSON_MAX_BYTES)
        .read_json()
        .map_err(|e| format!("parse response: {}", e))
}

fn ensure_path_matches_root(
    path_root: &F,
    expected_root: &F,
    tree_idx: usize,
) -> Result<(), String> {
    if path_root != expected_root {
        return Err(format!(
            "stale Merkle path for note at tree index {}: expected root {}, got {}",
            tree_idx,
            short(expected_root),
            short(path_root)
        ));
    }
    Ok(())
}

fn default_network_profile_path(wallet_path: &str) -> PathBuf {
    PathBuf::from(format!("{}.network.json", wallet_path))
}

fn load_network_profile(path: &Path) -> Result<ZoneProfile, String> {
    let data = std::fs::read_to_string(path).map_err(|e| format!("read network profile: {}", e))?;
    serde_json::from_str(&data).map_err(|e| format!("parse network profile: {}", e))
}

fn display_network_profile_json(profile: &ZoneProfile) -> String {
    serde_json::to_string_pretty(profile).unwrap()
}

fn save_network_profile(path: &Path, profile: &ZoneProfile) -> Result<(), String> {
    profile.validate()?;
    let data =
        serde_json::to_string_pretty(profile).map_err(|e| format!("serialize profile: {}", e))?;
    let (tmp, mut file) = create_private_temp_file(path, "network profile")?;
    file.write_all(data.as_bytes())
        .map_err(|e| format!("write profile tmp: {}", e))?;
    file.sync_all()
        .map_err(|e| format!("fsync profile tmp: {}", e))?;
    drop(file);
    std::fs::rename(&tmp, path).map_err(|e| format!("rename profile: {}", e))?;
    sync_parent_dir(path)
}

fn load_required_network_profile(wallet_path: &str) -> Result<ZoneProfile, String> {
    let profile_path = default_network_profile_path(wallet_path);
    let profile = load_network_profile(&profile_path).map_err(|e| {
        format!(
            "network profile is not configured: {}. Run `tzel-wallet profile init --rpc-url ... --producer-fee ... --producer-address ...`",
            e
        )
    })?;
    profile.validate()?;
    Ok(profile)
}

/// The DAL publisher the profile configures, required to submit.
fn dal_publisher(profile: &ZoneProfile) -> Result<zone::OctezDalPublisher, String> {
    let dal = profile.dal.clone().ok_or_else(|| {
        "this wallet profile has no DAL publisher: rerun `tzel-wallet profile init` with \
         --dal-node-url, --dal-slot, --dal-source-alias and --octez-node-endpoint"
            .to_string()
    })?;
    Ok(zone::OctezDalPublisher { profile: dal })
}

fn mutez_to_tez_string(amount_mutez: u64) -> String {
    let whole = amount_mutez / 1_000_000;
    let fractional = amount_mutez % 1_000_000;
    if fractional == 0 {
        return whole.to_string();
    }
    let mut out = format!("{}.{:06}", whole, fractional);
    while out.ends_with('0') {
        out.pop();
    }
    out
}

fn ensure_required_tx_fee(fee: u64, required_fee: u64) -> Result<(), String> {
    if fee < required_fee {
        return Err(format!(
            "fee below minimum: {} mutez < {} mutez ({} tez)",
            fee,
            required_fee,
            mutez_to_tez_string(required_fee),
        ));
    }
    Ok(())
}

fn resolve_requested_tx_fee(requested_fee: Option<u64>, required_fee: u64) -> Result<u64, String> {
    let fee = requested_fee.unwrap_or(required_fee);
    ensure_required_tx_fee(fee, required_fee)?;
    Ok(fee)
}

struct PreparedOutputNote {
    cm: F,
    enc: EncryptedNote,
    mh: F,
    rseed: F,
}

fn outgoing_recovery_plaintext(
    address: &PaymentAddress,
    role: OutgoingNoteRole,
    value: u64,
    rseed: F,
) -> OutgoingRecoveryPlaintext {
    OutgoingRecoveryPlaintext {
        role,
        value,
        rseed,
        d_j: address.d_j,
        auth_root: address.auth_root,
        auth_pub_seed: address.auth_pub_seed,
        nk_tag: address.nk_tag,
    }
}

fn build_output_note_inner(
    address: &PaymentAddress,
    value: u64,
    asset_id: &F,
    memo: Option<&[u8]>,
    outgoing: Option<(&F, OutgoingNoteRole)>,
) -> Result<PreparedOutputNote, String> {
    let rseed = random_felt();
    let rcm = derive_rcm(&rseed);
    let ek_v = Ek::from_bytes(&address.ek_v).map_err(|e| format!("invalid ek_v: {e}"))?;
    let ek_d = Ek::from_bytes(&address.ek_d).map_err(|e| format!("invalid ek_d: {e}"))?;
    let otag = owner_tag(&address.auth_root, &address.auth_pub_seed, &address.nk_tag);
    let cm = commit(&address.d_j, value, asset_id, &rcm, &otag);
    let mut enc = encrypt_note(value, &rseed, memo, &ek_v, &ek_d);
    if let Some((outgoing_seed, role)) = outgoing {
        let recovery = outgoing_recovery_plaintext(address, role, value, rseed);
        enc.outgoing_ct = encrypt_outgoing_recovery(outgoing_seed, &cm, &recovery);
    }
    let mh = memo_ct_hash(&enc);
    Ok(PreparedOutputNote { cm, enc, mh, rseed })
}

fn build_output_note_with_outgoing(
    address: &PaymentAddress,
    value: u64,
    memo: Option<&[u8]>,
    outgoing_seed: &F,
    role: OutgoingNoteRole,
) -> Result<PreparedOutputNote, String> {
    // Backwards-compatible v1 wrapper: tez asset. Multi-asset callers
    // (shield, eventually transfer/unshield) use
    // `build_output_note_with_outgoing_asset`.
    build_output_note_inner(
        address,
        value,
        &ASSET_TEZ,
        memo,
        Some((outgoing_seed, role)),
    )
}

fn build_output_note_with_outgoing_asset(
    address: &PaymentAddress,
    value: u64,
    asset_id: &F,
    memo: Option<&[u8]>,
    outgoing_seed: &F,
    role: OutgoingNoteRole,
) -> Result<PreparedOutputNote, String> {
    build_output_note_inner(address, value, asset_id, memo, Some((outgoing_seed, role)))
}

fn ensure_positive_dal_fee(dal_fee: u64) -> Result<(), String> {
    if dal_fee == 0 {
        return Err("dal_fee must be greater than zero".into());
    }
    Ok(())
}

// ═══════════════════════════════════════════════════════════════════════
// sp-client CLI
// ═══════════════════════════════════════════════════════════════════════

#[derive(Parser)]
#[command(name = "sp-client", about = "TzEL developer/test CLI wallet")]
struct Cli {
    #[arg(short, long, default_value = "wallet.json")]
    wallet: String,

    /// DANGEROUS: skip STARK proof generation and send TrustMeBro instead.
    /// The ledger accepts transactions without cryptographic verification.
    /// Only for local development/testing.
    #[arg(long)]
    trust_me_bro: bool,

    /// Path to the reprove binary
    #[arg(long, default_value = "reprove")]
    reprove_bin: String,

    /// Deprecated no-op (retained for CLI backwards compatibility; leanVM embeds its guest ELF).
    #[arg(long, default_value = ".", hide = true)]
    executables_dir: String,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a new wallet
    Keygen,
    /// Derive a new payment address
    Address,
    /// Export detection key (for delegation)
    ExportDetect {
        #[arg(long)]
        out: Option<String>,
    },
    /// Export viewing material for delegated scanning and note validation.
    ExportView {
        #[arg(long)]
        out: Option<String>,
    },
    /// Export outgoing viewing material for sent-output recovery.
    ExportOutgoing {
        #[arg(long)]
        out: Option<String>,
    },
    /// Scan ledger for new notes
    Scan {
        #[arg(short, long, default_value = "http://localhost:8080")]
        ledger: String,
    },
    /// Show wallet balance
    Balance,
    /// Transfer private notes to a recipient
    Transfer {
        #[arg(short, long, default_value = "http://localhost:8080")]
        ledger: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: u64,
        #[arg(long)]
        fee: Option<u64>,
        #[arg(long)]
        dal_fee: u64,
        #[arg(long)]
        dal_fee_address: String,
        #[arg(long)]
        memo: Option<String>,
    },
    /// Unshield: withdraw private notes to an L1 address
    Unshield {
        #[arg(short, long, default_value = "http://localhost:8080")]
        ledger: String,
        #[arg(long)]
        amount: u64,
        #[arg(long)]
        fee: Option<u64>,
        #[arg(long)]
        dal_fee: u64,
        #[arg(long)]
        dal_fee_address: String,
        #[arg(long)]
        recipient: String,
    },
}

pub fn sp_client_entry() {
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        eprintln!("error: {}", e);
        std::process::exit(1);
    }
}

struct ProveConfig {
    skip_proof: bool,
    reprove_bin: String,
    executables_dir: String,
    /// Upstream patch ②: when set, the CLI delegates proof generation to an
    /// HTTP proving-service (POST /v1/jobs + long-poll) instead of spawning
    /// `reprove` as a subprocess.
    proving_service_url: Option<String>,
}

impl ProveConfig {
    fn make_proof(&self, circuit: &str, args: &[String]) -> Result<Proof, String> {
        if self.skip_proof {
            eprintln!("WARNING: --trust-me-bro is set. Skipping STARK proof generation.");
            eprintln!(
                "WARNING: Transaction has NO cryptographic guarantee. DO NOT use in production."
            );
            Ok(Proof::TrustMeBro)
        } else if let Some(url) = &self.proving_service_url {
            generate_proof_via_service(url, &self.reprove_bin, &self.executables_dir, circuit, args)
        } else {
            generate_proof(&self.reprove_bin, &self.executables_dir, circuit, args)
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    let _wallet_lock = match &cli.cmd {
        Cmd::Keygen
        | Cmd::Address
        | Cmd::Scan { .. }
        | Cmd::Transfer { .. }
        | Cmd::Unshield { .. } => Some(acquire_wallet_lock(&cli.wallet)?),
        Cmd::ExportDetect { .. }
        | Cmd::ExportView { .. }
        | Cmd::ExportOutgoing { .. }
        | Cmd::Balance => None,
    };
    let pc = ProveConfig {
        skip_proof: cli.trust_me_bro,
        reprove_bin: cli.reprove_bin,
        executables_dir: cli.executables_dir,
        proving_service_url: None,
    };
    match cli.cmd {
        Cmd::Keygen => cmd_keygen(&cli.wallet, None),
        Cmd::Address => cmd_address(&cli.wallet),
        Cmd::ExportDetect { out } => cmd_export_detect(&cli.wallet, out.as_deref()),
        Cmd::ExportView { out } => cmd_export_view(&cli.wallet, out.as_deref()),
        Cmd::ExportOutgoing { out } => cmd_export_outgoing(&cli.wallet, out.as_deref()),
        Cmd::Scan { ledger } => cmd_scan(&cli.wallet, &ledger),
        Cmd::Balance => cmd_balance(&cli.wallet),
        Cmd::Transfer {
            ledger,
            to,
            amount,
            fee,
            dal_fee,
            dal_fee_address,
            memo,
        } => cmd_transfer(
            &cli.wallet,
            &ledger,
            &to,
            amount,
            fee,
            dal_fee,
            &dal_fee_address,
            memo,
            &pc,
        ),
        Cmd::Unshield {
            ledger,
            amount,
            fee,
            dal_fee,
            dal_fee_address,
            recipient,
        } => cmd_unshield(
            &cli.wallet,
            &ledger,
            amount,
            fee,
            dal_fee,
            &dal_fee_address,
            &recipient,
            &pc,
        ),
    }
}

// ═══════════════════════════════════════════════════════════════════════
// tzel-wallet CLI
// ═══════════════════════════════════════════════════════════════════════

#[derive(Parser)]
#[command(name = "tzel-wallet", about = "TzEL CLI wallet for a Tezos X zone")]
struct UserCli {
    #[arg(short, long, default_value = "wallet.json")]
    wallet: String,

    /// Path to the reprove binary.
    #[arg(long, default_value = "reprove")]
    reprove_bin: String,

    /// Deprecated no-op (retained for CLI backwards compatibility; leanVM embeds its guest ELF).
    #[arg(long, default_value = ".", hide = true)]
    executables_dir: String,

    /// Emit user-facing output as structured JSON on stdout instead of
    /// human-readable text. Human progress messages go to stderr.
    ///
    /// Schema: `{"schema_version":1,"command":"<subcommand>","result":{...}}`.
    #[arg(long, global = true)]
    json: bool,

    /// HTTP endpoint of a tzel proving-service. When set, every command
    /// that needs a STARK proof delegates to the service instead of
    /// spawning the local `reprove` binary.
    ///
    /// See tzel-infra/docs/proving-service-api.md for the API contract.
    #[arg(long, global = true)]
    proving_service_url: Option<String>,

    #[command(subcommand)]
    cmd: UserCmd,
}

// ── Phase events (upstream patch ④) ────────────────────────────────────
//
// Emit one JSON Lines record per progress milestone on stderr. The
// daemon parses these line-by-line and drives the `JobPhase` watch
// channel off them. Free-form `eprintln!` lines remain alongside so
// humans tailing logs still get readable text; the JSON event is
// emitted just before each free-form line.
//
// Schema (each line is one self-contained object terminated by `\n`):
//
//   {"event":"phase","phase":"<name>","ts":"<RFC3339>","detail":{...}}
//
// where <name> ∈
//   op_started | witness_built | proving_started | proving_finished |
//   submitting | submitted | failed.
//
// The events are emitted unconditionally — they are not gated on
// `--json` because they are progress signals for tooling, distinct
// from the end-of-run result envelope (which IS gated on `--json`).
// The line is always one record terminated by `\n` so `BufRead::lines`
// in the daemon parses cleanly.

/// Build an RFC3339-ish UTC timestamp with seconds precision. Avoids
/// pulling chrono in just for this — the daemon does not parse the
/// timestamp, it only forwards it for display, so a bespoke formatter
/// is enough. `1970-01-01T00:00:00Z` style.
fn phase_event_now_ts() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Days since epoch, then convert to civil date by the standard
    // "civil_from_days" algorithm. Cheap, branchless, chrono-free.
    let days = (secs / 86_400) as i64;
    let sod = (secs % 86_400) as u32;
    let (y, mo, d) = civil_from_days(days);
    let hh = sod / 3600;
    let mm = (sod / 60) % 60;
    let ss = sod % 60;
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, mo, d, hh, mm, ss)
}

/// Howard Hinnant's date algorithm — civil_from_days. Returns
/// (year, month [1..=12], day [1..=31]) for a UNIX-epoch day count.
fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u32, d as u32)
}

/// Emit one JSON-Lines phase event to stderr. `detail` is a
/// `serde_json::Value` (typically an object) — phase-specific fields.
/// Best-effort: a write failure is silently ignored, the CLI's primary
/// output channels are unaffected.
pub(crate) fn emit_phase_event(phase: &str, detail: serde_json::Value) {
    let line = serde_json::json!({
        "event": "phase",
        "phase": phase,
        "ts": phase_event_now_ts(),
        "detail": detail,
    });
    // Single write to stderr so the line cannot interleave with another
    // thread's output mid-record; `eprintln!` already line-buffers.
    eprintln!("{}", serde_json::to_string(&line).unwrap_or_default());
}

/// Convenience macro mirroring `serde_json::json!` for the `detail`
/// payload. Usage:
///
///   phase_event!("op_started", { "kind": "shield", "amount": 1000 });
macro_rules! phase_event {
    ($phase:expr, $detail:tt) => {{
        emit_phase_event($phase, serde_json::json!($detail));
    }};
}

// ── JSON output mode (upstream patch ①) ────────────────────────────────
//
// The `--json` flag flips a process-global atomic. `user_out!` chooses
// between `println!` (default) and a queued JSON envelope emitted at
// end-of-command by `emit_json_envelope`.
//
// Threading assumption: the wallet CLI is single-threaded — every
// subcommand runs to completion on the thread that called `run_user`,
// with blocking ureq HTTP and synchronous octez-client subprocesses.
// Under that assumption the asymmetry between a process-global
// `JSON_MODE` and a thread-local `USER_JSON_BUFFER` is harmless: every
// `user_json_put` and the closing `emit_json_envelope` execute on the
// same thread, so the buffer survives across calls until it's drained.
// If the CLI ever spawns worker threads (rayon, scoped threads, a
// tokio runtime) that call `user_json_put`, those contributions will
// be silently dropped at envelope-emit time — switch the buffer to a
// `Mutex<Map>` (or pass it through explicitly) before adding any such
// concurrency.

static JSON_MODE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

thread_local! {
    static USER_JSON_BUFFER: std::cell::RefCell<serde_json::Map<String, serde_json::Value>>
        = std::cell::RefCell::new(serde_json::Map::new());
}

const JSON_SCHEMA_VERSION: u32 = 1;

fn json_mode() -> bool {
    JSON_MODE.load(std::sync::atomic::Ordering::Relaxed)
}

fn set_json_mode(v: bool) {
    JSON_MODE.store(v, std::sync::atomic::Ordering::Relaxed);
}

fn user_json_put(key: &str, value: serde_json::Value) {
    USER_JSON_BUFFER.with(|b| {
        b.borrow_mut().insert(key.to_string(), value);
    });
}

fn emit_json_envelope(command: &str) {
    let result = USER_JSON_BUFFER.with(|b| std::mem::take(&mut *b.borrow_mut()));
    let envelope = serde_json::json!({
        "schema_version": JSON_SCHEMA_VERSION,
        "command": command,
        "result": serde_json::Value::Object(result),
    });
    println!("{}", serde_json::to_string(&envelope).unwrap());
}

macro_rules! user_out {
    (json: { $($key:expr => $value:expr),* $(,)? }, human: $fmt:literal $(, $arg:expr)* $(,)?) => {{
        if json_mode() {
            $(user_json_put($key, serde_json::json!($value));)*
            eprintln!($fmt $(, $arg)*);
        } else {
            println!($fmt $(, $arg)*);
        }
    }};
}

#[derive(Subcommand)]
enum UserCmd {
    /// Create a new wallet file.
    Init {
        /// Initialise `wallet.json.scanned` to this note-tree size
        /// instead of 0.
        ///
        /// **Precondition (load-bearing):** the `master_sk` written by this
        /// `cmd_init` invocation is freshly sampled — see `random_felt()`
        /// in `cmd_keygen`. No external party can have encrypted a note
        /// to a payment address derived from a `master_sk` that did not
        /// exist when the corresponding commitment was published, so
        /// commits in `[0..tree_size_at_init)` are guaranteed empty for
        /// this wallet and the historical scan can be skipped. On a
        /// long-running zone that's minutes of wallclock saved on the
        /// first sync (which currently holds the wallet flock and
        /// blocks every other wallet operation through the daemon).
        ///
        /// **Do NOT pass this flag from a key-import path** (a future
        /// feature where the caller seeds `master_sk` from an existing
        /// key rather than sampling a fresh one). For an imported key
        /// notes minted in `[0..N)` to that key DO exist in the zone
        /// and would be silently skipped — recoverable only by re-init
        /// at `scanned = 0`. The CLI cannot enforce this precondition
        /// (`master_sk` randomness is unobservable post-write); the
        /// caller is responsible.
        ///
        /// The CLI itself does no network I/O here. The caller (e.g. the
        /// wallet daemon) is responsible for reading the zone's
        /// `/tzel/state/tree/size` and threading the value here.
        ///
        /// Omitting the flag preserves the legacy behaviour
        /// (`scanned = 0`) — useful when the zone is unreachable at
        /// init time, or when the wallet should surface every
        /// historical note for any reason.
        #[arg(long, value_name = "N")]
        at_tree_size: Option<u64>,
    },
    /// Manage the saved network profile for this wallet.
    Profile {
        #[command(subcommand)]
        cmd: UserProfileCmd,
    },
    /// Derive a new receiving address.
    Receive,
    /// List every receiving address derived so far, with the total
    /// private balance bound to each (sum of locally-tracked notes,
    /// pending spends excluded). Read-only; does not derive a new
    /// address. Emits structured JSON under `--json`:
    ///   { addresses: [{ index, address, balance, available, notes }],
    ///     total, total_available }
    Addresses,
    /// Sync notes, spent nullifiers and deposit pools from the zone's state.
    Sync {
        /// Keep polling until interrupted.
        #[arg(long)]
        watch: bool,
        /// Poll interval for `sync --watch`.
        #[arg(long, default_value_t = 5)]
        interval_secs: u64,
        /// Checkpoint every N commits during a long sync. Each checkpoint
        /// persists `wallet.json.scanned` + any newly-discovered notes
        /// atomically and runs the cooperative-yield sentinel check
        /// (`<wallet>.yield`); a smaller N means the wallet daemon can
        /// preempt the sync sooner when it needs the flock for a slow op
        /// (shield / transfer / unshield), at the cost of more frequent
        /// `save_wallet` round-trips.
        ///
        /// Default 250 is the conservative end of the 250–500 range PR
        /// #24 flagged as the post-#25 retune target. PR #25's parallel
        /// HTTP + decrypt accelerations raise per-commit throughput to
        /// the point where one fsync per 50 commits is a measurable
        /// share of wallclock; at K=250 the per-checkpoint persist drops
        /// to ~1.4 fsyncs/s sustained on a fast-enough operator. Numbers
        /// in this PR's description and
        /// `docs/sync-acceleration-design.md` are estimates: sub-1 %
        /// overhead per checkpoint at this granularity, ~10 s of
        /// loss-on-interrupt the next sync redoes cheaply, sub-ms
        /// sentinel stat(). **The K=250 dial is orthogonal to the
        /// throughput dial** N (concurrent HTTP reads, design doc §2.A)
        /// — `services/scan-bench/` in tzel-infra measures the latter
        /// only. A `save_wallet` micro-bench would refine THIS default.
        ///
        /// Don't drop below ~10 (the per-checkpoint `save_wallet` and
        /// stat() begin to dominate the per-commit fetch work) or push
        /// past ~500 (loss-on-interrupt becomes user-visible during
        /// a long initial sync, defeating the cooperative-yield point).
        /// On slow / synchronously-replicated storage (encrypted
        /// overlays, network-mounted home-dirs), raise to 100–200 to
        /// amortize the fsync. On fast operator boxes (NVMe, ext4,
        /// no overlay) and when sub-second preemption matters, drop
        /// to 20–30. `0` is rejected (would loop forever).
        ///
        /// Combines with `--watch`: each polling iteration honours
        /// this value independently.
        ///
        /// Env var: `TZEL_SYNC_CHECKPOINT_EVERY` overrides the default
        /// (the explicit CLI flag wins over the env if both are set).
        #[arg(
            long,
            env = "TZEL_SYNC_CHECKPOINT_EVERY",
            default_value_t = DEFAULT_CHECKPOINT_EVERY as u64,
        )]
        checkpoint_every: u64,
    },
    /// Show local private balance plus the zone's deposit-pool balances
    /// when a profile is configured.
    Balance,
    /// Check whether the wallet profile and the zone's node are usable.
    Check,
    /// Confirm the wallet's network profile reaches a node of a zone where
    /// TzEL is active. A one-shot check (no wallet-state reads) the
    /// daemon/entrypoint can run at startup.
    CheckNetwork,
    /// Prepare a deposit of tez into a fresh self-owned pool. The wallet
    /// allocates a new auth-tree address, derives a deterministic blind,
    /// computes `pubkey_hash = H(0x04, auth_domain, auth_root,
    /// auth_pub_seed, blind)`, saves the pending pool, and prints the
    /// EVM gateway call that credits `amount` mutez to the pool. The
    /// caller signs and sends that transaction from a public account.
    /// Recipient, fee, and memo are decided later at shield time.
    Deposit {
        /// Amount in mutez (1 tez = 1_000_000 mutez). Only tez can be
        /// deposited for now.
        #[arg(long)]
        amount: u64,
    },
    /// Reconstruct `PendingDeposit` entries from the seed alone after a
    /// wallet-file loss. For each candidate `(address_index,
    /// deposit_nonce)` pair within the bounds, derive the deterministic
    /// blind, compute the pubkey_hash, and probe the zone for a
    /// non-zero balance. Each found pool is added to
    /// `pending_deposits` and the local `deposit_nonce` counter is
    /// bumped past the highest recovered value so a subsequent
    /// `deposit` doesn't collide with an existing pool. The address
    /// derivation requires a full LMS rebuild per address index, so
    /// this command is slow (~tens of seconds per address).
    RecoverDeposits {
        /// Inclusive upper bound on `address_index` to scan. Default
        /// is 16 — the address-index space is `u32`, but realistic
        /// users only ever consume small values.
        #[arg(long, default_value_t = 16)]
        max_address_index: u32,
        /// Inclusive upper bound on `deposit_nonce` to scan per
        /// address. Default is 16 — the nonce space is `u64`, but
        /// realistic users only ever consume small values.
        #[arg(long, default_value_t = 16)]
        max_deposit_nonce: u64,
    },
    /// Drain a deposit pool into a shielded note owned by the pool's own
    /// auth tree. The shield circuit verifies an in-circuit LM-OTS signature
    /// under the recipient's auth tree, so only the wallet that owns the
    /// pool's `(auth_root, auth_pub_seed, blind)` can shield against it.
    Shield {
        /// Hex pubkey_hash identifying the deposit pool to drain.
        #[arg(long)]
        pubkey_hash: String,
        /// Recipient note value. Defaults to the pool balance minus
        /// `required_tx_fee + producer_fee`. Pool balance must be at least
        /// `amount + required_tx_fee + producer_fee`.
        #[arg(long)]
        amount: Option<u64>,
        /// Asset to shield. Defaults to tez (asset_id = 0). Pass a hex
        /// asset_id (e.g. derived from an L1 FA2 ticketer address via
        /// `tzel_core::derive_asset_id`) to drain an FA2 pool instead.
        #[arg(long)]
        asset: Option<String>,
    },
    /// Send shielded funds to another payment address.
    Send {
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: u64,
        #[arg(long)]
        fee: Option<u64>,
        #[arg(long)]
        memo: Option<String>,
        /// Asset the recipient receives. Defaults to tez. Pass a hex
        /// asset_id (or "tez"/"0") to send a non-tez asset. The
        /// wallet picks notes of this asset for the recipient amount;
        /// tez notes are still used to cover fee + producer fee
        /// (which must stay tez).
        #[arg(long)]
        asset: Option<String>,
    },
    /// Unshield private notes to a public account of the zone.
    Unshield {
        #[arg(long)]
        amount: u64,
        #[arg(long)]
        fee: Option<u64>,
        /// The recipient: `tezos:<tz1|tz2|tz3|KT1>` or
        /// `ethereum:0x<40 hex>`; a bare Tezos or `0x` address is
        /// qualified.
        #[arg(long)]
        recipient: String,
        /// Asset to exit. Defaults to tez, the only asset the zone pays
        /// out for now.
        #[arg(long)]
        asset: Option<String>,
    },
    /// Export detection material for delegated scanning.
    ExportDetect {
        #[arg(long)]
        out: Option<String>,
    },
    /// Export viewing material for delegated scanning and note validation.
    ExportView {
        #[arg(long)]
        out: Option<String>,
    },
    /// Export outgoing viewing material for sent-output recovery.
    ExportOutgoing {
        #[arg(long)]
        out: Option<String>,
    },
    /// Manage a watch-only detection or viewing wallet.
    Watch {
        #[command(subcommand)]
        cmd: UserWatchCmd,
    },
}

#[derive(Subcommand)]
enum UserWatchCmd {
    /// Initialize a watch-only wallet from exported detection or viewing material.
    Init {
        #[arg(long)]
        material: String,
        #[arg(long)]
        force: bool,
    },
    /// Sync a watch-only wallet from the zone's state.
    Sync {
        /// Keep polling until interrupted.
        #[arg(long)]
        watch: bool,
        /// Poll interval for `watch sync --watch`.
        #[arg(long, default_value_t = 5)]
        interval_secs: u64,
    },
    /// Show sanitized watch-only state.
    Show,
}

#[derive(Subcommand)]
enum UserProfileCmd {
    /// Save the profile of the Tezos X zone this wallet uses.
    Init {
        /// Public JSON-RPC endpoint of an EVM node of the zone.
        #[arg(long)]
        rpc_url: String,
        /// Private JSON-RPC endpoint of a node of the zone, which serves
        /// `stateValue`/`stateSubkeys`. Defaults to --rpc-url.
        #[arg(long)]
        state_rpc_url: Option<String>,
        /// Fee paid to the payload's producer, in mutez (> 0).
        #[arg(long)]
        producer_fee: u64,
        /// Payment address file of the producer-fee recipient.
        #[arg(long)]
        producer_address: String,
        /// Burned fee offered, in percent of the current required fee.
        #[arg(long, default_value_t = 150)]
        fee_margin_percent: u32,
        /// DAL node that publishes payloads. Needed to submit operations.
        #[arg(long, requires_all = ["dal_slot", "dal_source_alias", "octez_node_endpoint"])]
        dal_node_url: Option<String>,
        /// DAL slot index a payload chunk is published on; repeat for
        /// payloads larger than a slot.
        #[arg(long = "dal-slot")]
        dal_slot: Vec<u8>,
        /// `octez-client` alias of the L1 key that publishes payloads.
        #[arg(long)]
        dal_source_alias: Option<String>,
        #[arg(long)]
        octez_node_endpoint: Option<String>,
        #[arg(long)]
        octez_client_dir: Option<String>,
        #[arg(long)]
        octez_protocol: Option<String>,
        #[arg(long)]
        octez_client_bin: Option<String>,
        #[arg(long)]
        force: bool,
    },
    /// Print the saved network profile as JSON.
    Show,
}

pub fn tzel_wallet_entry() {
    let cli = UserCli::parse();
    if let Err(e) = run_user(cli) {
        eprintln!("error: {}", e);
        std::process::exit(1);
    }
}

#[derive(Parser)]
#[command(
    name = "tzel-detect",
    about = "TzEL watch-only detection/viewing service"
)]
struct DetectServiceCli {
    #[arg(short, long, default_value = "watch.json")]
    wallet: String,
    #[arg(long, default_value = "127.0.0.1:8789")]
    bind: String,
    #[arg(long, default_value_t = 5)]
    interval_secs: u64,
}

#[derive(Clone)]
struct DetectServiceState {
    wallet: String,
    sync_lock: std::sync::Arc<tokio::sync::Mutex<()>>,
}

#[derive(Serialize)]
struct DetectServiceSyncResp {
    summary: WatchSyncSummary,
    status: WatchWalletStatus,
}

pub fn tzel_detect_entry() {
    let cli = DetectServiceCli::parse();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    if let Err(e) = runtime.block_on(run_detect_service(cli)) {
        eprintln!("error: {}", e);
        std::process::exit(1);
    }
}

async fn run_detect_service(cli: DetectServiceCli) -> Result<(), String> {
    validate_detection_service_wallet(&cli.wallet)?;

    // Log the watch-mode at startup. The `tzel-detect` binary
    // intentionally supports all three watch modes (Detect / View /
    // Outgoing — see `apply_watch_feed`), but the binary name only
    // telegraphs the most-restricted mode. Operators reading a daemon
    // log expecting "tzel-detect" to mean "only detect_root loaded"
    // could be surprised when full memo decryption runs because the
    // wallet file is actually in View mode. Surface the mode
    // explicitly at startup so the deployed key class is visible.
    match load_watch_wallet(&cli.wallet) {
        Ok(WatchWalletFile::Detect { .. }) => {
            eprintln!(
                "tzel-detect: watch wallet `{}` loaded in DETECT mode \
                 (cheap match-detection only; memo contents stay encrypted)",
                cli.wallet,
            );
        }
        Ok(WatchWalletFile::View { .. }) => {
            eprintln!(
                "tzel-detect: watch wallet `{}` loaded in VIEW mode \
                 (memo decryption runs on this host; treat key material as confidential)",
                cli.wallet,
            );
        }
        Ok(WatchWalletFile::Outgoing { .. }) => {
            eprintln!(
                "tzel-detect: watch wallet `{}` loaded in OUTGOING mode \
                 (sender-side recovery of own outgoing notes runs on this host)",
                cli.wallet,
            );
        }
        Err(_) => {
            // validate_detection_service_wallet already passed, so a
            // load error here would be transient (race with the
            // watcher being rewritten). Skip the log line — the
            // background tick loop will retry.
        }
    }

    let state = DetectServiceState {
        wallet: cli.wallet.clone(),
        sync_lock: std::sync::Arc::new(tokio::sync::Mutex::new(())),
    };

    let background_state = state.clone();
    let interval_secs = cli.interval_secs.max(1);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let _guard = background_state.sync_lock.lock().await;
            // Log errors instead of swallowing them. Earlier
            // drafts used `let _ = ...`; a network blip or
            // misconfiguration would leave the daemon polling
            // silently forever, with no signal to the operator
            // that scans were actually failing. eprintln is the
            // simplest available sink (the daemon doesn't pull
            // in a structured-log crate); operators can capture
            // stderr via systemd / docker logs.
            if let Err(err) = run_detection_service_once(&background_state.wallet) {
                eprintln!("tzel-detect: background scan failed: {}", err);
            }
        }
    });

    let app = axum::Router::new()
        .route("/healthz", axum::routing::get(detect_service_healthz))
        .route("/v1/status", axum::routing::get(detect_service_get_status))
        .route("/v1/sync", axum::routing::post(detect_service_post_sync))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(&cli.bind)
        .await
        .map_err(|e| format!("bind detection service {}: {}", cli.bind, e))?;
    println!("Detection service listening on http://{}", cli.bind);
    axum::serve(listener, app)
        .await
        .map_err(|e| format!("run detection service: {}", e))
}

async fn detect_service_healthz() -> &'static str {
    "ok"
}

async fn detect_service_get_status(
    axum::extract::State(state): axum::extract::State<DetectServiceState>,
) -> Result<axum::Json<WatchWalletStatus>, (axum::http::StatusCode, String)> {
    load_detection_service_status(&state.wallet)
        .map(axum::Json)
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e))
}

async fn detect_service_post_sync(
    axum::extract::State(state): axum::extract::State<DetectServiceState>,
) -> Result<axum::Json<DetectServiceSyncResp>, (axum::http::StatusCode, String)> {
    let _guard = state.sync_lock.lock().await;
    let (status, summary) = run_detection_service_once(&state.wallet)
        .map_err(|e| (axum::http::StatusCode::BAD_GATEWAY, e))?;
    Ok(axum::Json(DetectServiceSyncResp { summary, status }))
}

fn run_user(cli: UserCli) -> Result<(), String> {
    let _wallet_lock = match &cli.cmd {
        UserCmd::Init { .. }
        | UserCmd::Receive
        | UserCmd::Sync { .. }
        | UserCmd::Deposit { .. }
        | UserCmd::RecoverDeposits { .. }
        | UserCmd::Shield { .. }
        | UserCmd::Send { .. }
        | UserCmd::Unshield { .. } => Some(acquire_wallet_lock(&cli.wallet)?),
        UserCmd::Profile { .. }
        | UserCmd::Balance
        | UserCmd::Addresses
        | UserCmd::Check
        | UserCmd::CheckNetwork
        | UserCmd::ExportDetect { .. }
        | UserCmd::ExportView { .. }
        | UserCmd::ExportOutgoing { .. } => None,
        UserCmd::Watch { cmd } => match cmd {
            UserWatchCmd::Init { .. } | UserWatchCmd::Sync { .. } => {
                Some(acquire_wallet_lock(&cli.wallet)?)
            }
            UserWatchCmd::Show => None,
        },
    };

    // Upstream patch ①: propagate --json into the process-global flag so
    // the 14 subcommand handlers' `user_out!` calls pick it up without
    // needing a per-call parameter.
    set_json_mode(cli.json);

    let pc = ProveConfig {
        skip_proof: false,
        reprove_bin: cli.reprove_bin,
        executables_dir: cli.executables_dir,
        // Upstream patch ②: propagate --proving-service-url (declared by
        // patch ① on UserCli) into ProveConfig.
        proving_service_url: cli.proving_service_url,
    };

    // Name of the subcommand — used as the `command` field of the JSON
    // envelope emitted at end-of-run when --json is set.
    let command_name: &'static str = match &cli.cmd {
        UserCmd::Init { .. } => "init",
        UserCmd::Profile { .. } => "profile",
        UserCmd::Receive => "receive",
        UserCmd::Addresses => "addresses",
        UserCmd::Sync { .. } => "sync",
        UserCmd::Balance => "balance",
        UserCmd::Check => "check",
        UserCmd::CheckNetwork => "check-network",
        UserCmd::Deposit { .. } => "deposit",
        UserCmd::RecoverDeposits { .. } => "recover-deposits",
        UserCmd::Shield { .. } => "shield",
        UserCmd::Send { .. } => "send",
        UserCmd::Unshield { .. } => "unshield",
        UserCmd::ExportDetect { .. } => "export-detect",
        UserCmd::ExportView { .. } => "export-view",
        UserCmd::ExportOutgoing { .. } => "export-outgoing",
        UserCmd::Watch { .. } => "watch",
    };

    let outcome: Result<(), String> = match cli.cmd {
        UserCmd::Init { at_tree_size } => cmd_keygen(&cli.wallet, at_tree_size),
        UserCmd::Profile { cmd } => run_user_profile(&cli.wallet, cmd),
        UserCmd::Receive => cmd_address(&cli.wallet),
        UserCmd::Addresses => cmd_addresses(&cli.wallet),
        UserCmd::Sync {
            watch,
            interval_secs,
            checkpoint_every,
        } => {
            let profile = load_required_network_profile(&cli.wallet)?;
            // Cast u64 → usize: on 32-bit `as usize` would saturate, but
            // the cmd_sync inner loop uses `std::cmp::min(..,
            // tree_size)` so a saturated value just acts as "do the
            // whole tree in one batch". Validity (>0) is checked there.
            let checkpoint_every = checkpoint_every as usize;
            if watch {
                cmd_sync_watch(&cli.wallet, &profile, interval_secs, checkpoint_every)
            } else {
                cmd_sync(&cli.wallet, &profile, checkpoint_every)
            }
        }
        UserCmd::Balance => cmd_user_balance(&cli.wallet),
        UserCmd::Check => {
            let profile = load_required_network_profile(&cli.wallet)?;
            cmd_wallet_check(&cli.wallet, &profile)
        }
        UserCmd::CheckNetwork => {
            let profile = load_required_network_profile(&cli.wallet)?;
            cmd_check_network(&profile)
        }
        UserCmd::Deposit { amount } => {
            let profile = load_required_network_profile(&cli.wallet)?;
            cmd_deposit(&cli.wallet, &profile, amount)
        }
        UserCmd::RecoverDeposits {
            max_address_index,
            max_deposit_nonce,
        } => {
            let profile = load_required_network_profile(&cli.wallet)?;
            cmd_recover_deposits(&cli.wallet, &profile, max_address_index, max_deposit_nonce)
        }
        UserCmd::Shield {
            pubkey_hash,
            amount,
            asset,
        } => {
            let profile = load_required_network_profile(&cli.wallet)?;
            let asset_id = match asset {
                None => ASSET_TEZ,
                Some(ref hex) => parse_asset_id_hex(hex)?,
            };
            cmd_shield(&cli.wallet, &profile, &pubkey_hash, amount, asset_id, &pc)
        }
        UserCmd::Send {
            to,
            amount,
            fee,
            memo,
            asset,
        } => {
            let profile = load_required_network_profile(&cli.wallet)?;
            let asset_id = match asset {
                None => ASSET_TEZ,
                Some(ref hex) => parse_asset_id_hex(hex)?,
            };
            cmd_send(&cli.wallet, &profile, &to, amount, fee, memo, asset_id, &pc)
        }
        UserCmd::Unshield {
            amount,
            fee,
            recipient,
            asset,
        } => {
            let profile = load_required_network_profile(&cli.wallet)?;
            let asset_id = match asset {
                None => ASSET_TEZ,
                Some(ref hex) => parse_asset_id_hex(hex)?,
            };
            cmd_unshield_zone(
                &cli.wallet,
                &profile,
                amount,
                fee,
                &recipient,
                asset_id,
                &pc,
            )
        }
        UserCmd::ExportDetect { out } => cmd_export_detect(&cli.wallet, out.as_deref()),
        UserCmd::ExportView { out } => cmd_export_view(&cli.wallet, out.as_deref()),
        UserCmd::ExportOutgoing { out } => cmd_export_outgoing(&cli.wallet, out.as_deref()),
        UserCmd::Watch { cmd } => run_watch_wallet(&cli.wallet, cmd),
    };
    // Upstream patch ④: phase event — terminal failure. The daemon picks
    // this up from stderr and flips the JobPhase to Failed; the human
    // error message is the CLI's existing stderr write (eprintln in the
    // bin entry point).
    if let Err(e) = &outcome {
        // `reason` is a short slug used for telemetry / log filtering;
        // `detail` carries the full error string so the daemon's
        // CliOutput.stderr still carries the same bytes for display.
        let reason: &str = e
            .split(|c: char| c == ':' || c.is_ascii_whitespace())
            .next()
            .unwrap_or("error");
        phase_event!("failed", {
            "reason": reason,
            "detail": e,
        });
    }

    // Upstream patch ①: emit the accumulated JSON envelope exactly once
    // on success. On error we fall through so the caller's error handler
    // reports via stderr + non-zero exit.
    if outcome.is_ok() && json_mode() {
        emit_json_envelope(command_name);
    }
    outcome
}

fn run_user_profile(wallet_path: &str, cmd: UserProfileCmd) -> Result<(), String> {
    let path = default_network_profile_path(wallet_path);
    match cmd {
        UserProfileCmd::Init {
            rpc_url,
            state_rpc_url,
            producer_fee,
            producer_address,
            fee_margin_percent,
            dal_node_url,
            dal_slot,
            dal_source_alias,
            octez_node_endpoint,
            octez_client_dir,
            octez_protocol,
            octez_client_bin,
            force,
        } => {
            if path.exists() && !force {
                return Err(format!(
                    "{} already exists; pass --force to overwrite it",
                    path.display()
                ));
            }
            let dal = match dal_node_url {
                None => None,
                Some(dal_node_url) => Some(zone::DalPublisherProfile {
                    dal_node_url,
                    slots: dal_slot,
                    source_alias: dal_source_alias
                        .ok_or("--dal-node-url needs --dal-source-alias")?,
                    octez_client_bin: octez_client_bin
                        .unwrap_or_else(zone::default_octez_client_bin),
                    octez_client_dir,
                    octez_node_endpoint: octez_node_endpoint
                        .ok_or("--dal-node-url needs --octez-node-endpoint")?,
                    octez_protocol,
                }),
            };
            let profile = ZoneProfile {
                network: zone::ZONE_NETWORK.into(),
                rpc_url,
                state_rpc_url,
                producer_fee,
                producer_address: load_address(&producer_address)?,
                fee_margin_percent,
                dal,
            };
            save_network_profile(&path, &profile)?;
            let profile_value = serde_json::to_value(&profile).unwrap_or(serde_json::Value::Null);
            user_out!(
                json: {
                    "saved" => true,
                    "network" => &profile.network,
                    "path" => path.display().to_string(),
                    "profile" => profile_value,
                },
                human: "Saved {} profile to {}",
                profile.network, path.display()
            );
            if !json_mode() {
                println!("{}", display_network_profile_json(&profile));
            }
            Ok(())
        }
        UserProfileCmd::Show => {
            let profile = load_network_profile(&path)?;
            if json_mode() {
                let profile_value =
                    serde_json::to_value(&profile).unwrap_or(serde_json::Value::Null);
                user_json_put("profile", profile_value);
            } else {
                println!("{}", display_network_profile_json(&profile));
            }
            Ok(())
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Proving helper — shells out to reprove binary
// ═══════════════════════════════════════════════════════════════════════

/// Felt252 as a hex string for BigUintAsHex format.
fn felt_to_hex(f: &F) -> String {
    // Convert LE bytes to big integer, then to hex
    let mut val = [0u8; 32];
    val.copy_from_slice(f);
    // Reverse to big-endian for hex display
    let mut be = [0u8; 32];
    for i in 0..32 {
        be[i] = val[31 - i];
    }
    // Strip leading zeros
    let hex_str = hex::encode(be);
    let trimmed = hex_str.trim_start_matches('0');
    if trimmed.is_empty() {
        "0x0".to_string()
    } else {
        format!("0x{}", trimmed)
    }
}

fn felt_u64_to_hex(v: u64) -> String {
    format!("0x{:x}", v)
}

/// Parse a `--pubkey-hash` argument. Accepts exactly one canonical
/// form: 64 lowercase hex characters, no `0x` prefix, no `deposit:`
/// prefix. This matches what `pubkey_hash_hex` prints, so a user
/// can copy a value out of `tzel-wallet check` / `tzel-wallet
/// balance` directly. Reject the alternate forms outright — there
/// is no live system to be backwards-compatible with.
fn parse_pubkey_hash_hex(value: &str) -> Result<F, String> {
    if value.starts_with("0x") || value.starts_with("0X") {
        return Err("pubkey_hash must be 64 lowercase hex chars (no `0x` prefix)".into());
    }
    if value.starts_with(DEPOSIT_RECIPIENT_PREFIX) {
        return Err(format!(
            "pubkey_hash must be 64 lowercase hex chars (no `{}` prefix)",
            DEPOSIT_RECIPIENT_PREFIX,
        ));
    }
    if value.len() != 64 {
        return Err(format!(
            "pubkey_hash must be 64 lowercase hex chars; got {} chars",
            value.len(),
        ));
    }
    if value.chars().any(|c| !matches!(c, '0'..='9' | 'a'..='f')) {
        return Err("pubkey_hash must be lowercase hex (0-9, a-f) only".into());
    }
    let bytes = hex::decode(value).map_err(|e| format!("invalid pubkey_hash hex: {}", e))?;
    let mut out = ZERO;
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn pubkey_hash_hex(pubkey_hash: &F) -> String {
    hex::encode(pubkey_hash)
}

/// Parse a CLI-supplied asset_id. Accepts the canonical lowercase
/// 64-char hex with optional `0x` prefix, OR the literal "tez" /
/// "0" / "" as syntactic sugar for ASSET_TEZ. The asset_id is just a
/// felt252 (32 bytes), so the parsing rules mirror `parse_pubkey_hash_hex`
/// with a couple of friendly shorthands at the front.
fn parse_asset_id_hex(value: &str) -> Result<F, String> {
    let stripped = value.trim();
    if stripped.is_empty() || stripped.eq_ignore_ascii_case("tez") || stripped == "0" {
        return Ok(ASSET_TEZ);
    }
    let body = stripped
        .strip_prefix("0x")
        .or_else(|| stripped.strip_prefix("0X"))
        .unwrap_or(stripped);
    if body.len() > 64 {
        return Err(format!(
            "asset_id must be at most 64 hex chars; got {}",
            body.len()
        ));
    }
    let padded = format!("{:0>64}", body);
    if padded
        .chars()
        .any(|c| !matches!(c, '0'..='9' | 'a'..='f' | 'A'..='F'))
    {
        return Err("asset_id must be hex (0-9, a-f) only".into());
    }
    let bytes = hex::decode(&padded).map_err(|e| format!("invalid asset_id hex: {}", e))?;
    let mut out = ZERO;
    out.copy_from_slice(&bytes);
    Ok(out)
}

const WITNESS_TEMP_PREFIX: &str = "tzel-witness-";

/// Witness files left unlocked this long are taken to be stale. The window
/// covers the moment between a file's creation and its creator locking it.
const STALE_WITNESS_AGE: std::time::Duration = std::time::Duration::from_secs(60);

/// A private (0600) temp file for the prover's arguments, which hold the
/// whole witness: spending keys, one-time signatures and note openings. It is
/// removed when dropped, but proving is long and a killed wallet leaves it
/// behind, so it goes in `$XDG_RUNTIME_DIR` when that works (per user, 0700,
/// memory backed, cleared at logout) rather than on disk. The file stays
/// locked while it is in use, and unlocked witness files older than a minute
/// are removed first: a lock, unlike a pid, is seen across pid namespaces.
fn witness_temp_file() -> Result<tempfile::NamedTempFile, String> {
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|dir| dir.is_dir());
    let create = |dir: &Path| {
        remove_stale_witness_files(dir);
        tempfile::Builder::new()
            .prefix(WITNESS_TEMP_PREFIX)
            .tempfile_in(dir)
    };
    let file = match runtime_dir.as_deref().map(create) {
        Some(Ok(file)) => file,
        // Not ours to write (e.g. after `su` without a login shell): fall
        // back to the shared temp directory.
        _ => create(&std::env::temp_dir()).map_err(|e| format!("tempfile: {}", e))?,
    };
    file.as_file()
        .try_lock()
        .map_err(|e| format!("lock witness file: {}", e))?;
    Ok(file)
}

#[cfg(unix)]
fn remove_stale_witness_files(dir: &Path) {
    use std::os::unix::fs::MetadataExt;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    // Our uid, without a libc dependency: /proc/self belongs to us.
    let Ok(uid) = std::fs::metadata("/proc/self").map(|m| m.uid()) else {
        return;
    };
    for entry in entries.flatten() {
        let is_witness = entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(WITNESS_TEMP_PREFIX));
        if !is_witness {
            continue;
        }
        let path = entry.path();
        // Not followed: only our own regular files, left alone for a while.
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let old = meta
            .modified()
            .ok()
            .and_then(|m| m.elapsed().ok())
            .is_some_and(|age| age >= STALE_WITNESS_AGE);
        if !meta.is_file() || meta.uid() != uid || !old {
            continue;
        }
        let Ok(file) = std::fs::File::open(&path) else {
            continue;
        };
        // A live wallet holds the lock for as long as the file is in use.
        if file.try_lock().is_ok() {
            let _ = std::fs::remove_file(&path);
        }
    }
}

#[cfg(not(unix))]
fn remove_stale_witness_files(_dir: &Path) {}

/// Call the reprover to generate a ZK proof.
/// `circuit` is "run_shield", "run_transfer", or "run_unshield".
/// `args` is the list of felt252 values (already length-prefixed for Array<felt252>).
fn generate_proof(
    reprove_bin: &str,
    executables_dir: &str,
    circuit: &str,
    args: &[String],
) -> Result<Proof, String> {
    let executable = format!("{}/{}.executable.json", executables_dir, circuit);
    let args_file = witness_temp_file()?;
    let args_json = serde_json::to_string(&args).map_err(|e| format!("json: {}", e))?;
    std::fs::write(args_file.path(), &args_json).map_err(|e| format!("write: {}", e))?;

    let proof_file = tempfile::NamedTempFile::new().map_err(|e| format!("tempfile: {}", e))?;

    // Upstream patch ④: phase event — local reprove subprocess about to
    // start. We don't have a job_id (subprocess), and the program_hash
    // requires a separate `reprove --program-hash` invocation that the
    // local path skips, so emit empty strings for those fields.
    let proving_started_at = std::time::Instant::now();
    phase_event!("proving_started", {
        "prover_url": "local:reprove",
        "prover_job_id": "",
        "program_hash": "",
    });
    eprintln!("Generating proof for {} ({} args)...", circuit, args.len());
    let output = std::process::Command::new(reprove_bin)
        .arg(&executable)
        .arg("--arguments-file")
        .arg(args_file.path())
        .arg("--output")
        .arg(proof_file.path())
        .output()
        .map_err(|e| {
            format!(
                "reprove failed to start: {} (is '{}' in PATH?)",
                e, reprove_bin
            )
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("reprove failed: {}", stderr));
    }

    // Parse the proof bundle
    let bundle_json =
        std::fs::read_to_string(proof_file.path()).map_err(|e| format!("read proof: {}", e))?;
    let bundle: VerifyProofBundle =
        serde_json::from_str(&bundle_json).map_err(|e| format!("parse proof: {}", e))?;

    let proof_kb = bundle.proof_bytes.len() / 1024;
    // Upstream patch ④: phase event — proof bundle parsed.
    phase_event!("proving_finished", {
        "proof_bytes": bundle.proof_bytes.len() as u64,
        "public_outputs": bundle.output_preimage.len() as u32,
        "duration_ms": proving_started_at.elapsed().as_millis() as u64,
    });
    eprintln!(
        "Proof generated: {} KB, {} public outputs",
        proof_kb,
        bundle.output_preimage.len()
    );

    Ok(Proof::Stark {
        proof_bytes: bundle.proof_bytes,
        output_preimage: bundle.output_preimage,
    })
}

// ═══════════════════════════════════════════════════════════════════════
// Proving via HTTP proving-service (upstream patch ②)
// ═══════════════════════════════════════════════════════════════════════
//
// POST the witness to a proving-service endpoint and long-poll until the
// proof bundle is ready. Returns a `Proof::Stark` equivalent to what
// `generate_proof` returns when spawning `reprove` locally.
//
// API contract (see tzel-infra/docs/proving-service-api.md):
//   POST {url}/v1/jobs    {"program_hash": "<64-hex>", "arguments": [...]}
//     → 202 {"job_id": "...", "status": "queued", ...}
//   GET  {url}/v1/jobs/{id}?wait=30
//     → 200 {"status": "queued|running|done|failed", "proof_bundle": {...}, ...}
//
// The `program_hash` is computed locally by invoking `reprove --program-hash`
// — the reprove binary is still required at runtime to derive the hash for
// the specific cairo executable. Deferring this to the service would
// require the service to know which executable corresponds to which
// `circuit` name, which is a premature coupling.
//
// HTTP transport uses `ureq` (already a wallet dep — same crate that
// powers `get_text`, `get_json`, `post_json` above) with explicit
// per-request timeouts to match the CLI-wide liveness story:
//   - connect timeout  5 s — slow DNS / unreachable host fails fast
//   - global  timeout 35 s — per call, covering ?wait=30 long-poll + slack
//
// The poll loop is capped at `PROVING_SERVICE_POLL_CAP` iterations × 30 s
// per wait = documented worst-case ceiling below.

/// Max number of 30-second long-poll iterations before we give up on a job.
/// 60 × 30 s = 30 min worst-case before the CLI aborts with a timeout
/// error. This is deliberately generous: shield proofs typically complete
/// in 30-60 s, but shadownet retry backoffs can push a job into minutes.
const PROVING_SERVICE_POLL_CAP: usize = 60;

/// Number of consecutive polls returning `status:"unknown"` before we
/// abort — a healthy service never reports this.
const PROVING_SERVICE_MAX_UNKNOWN: usize = 3;

/// Per-request connect timeout.
const PROVING_SERVICE_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Per-request global timeout. Must be > long-poll `wait` so the server
/// has a chance to respond before the client side aborts.
const PROVING_SERVICE_GLOBAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(35);

fn generate_proof_via_service(
    service_url: &str,
    reprove_bin: &str,
    executables_dir: &str,
    circuit: &str,
    args: &[String],
) -> Result<Proof, String> {
    // Resolve program_hash by querying the proving-service's program
    // registry (`GET /v1/programs`). This avoids requiring the CLI's
    // environment to have the cairo executables at `{executables_dir}/
    // {circuit}.executable.json`: when the daemon spawns the CLI as a
    // subprocess with only `--proving-service-url` set, it does not also
    // pass `--executables-dir`, so the legacy local-hash path fails with
    // a spurious "Failed to open file" error before the HTTP POST runs.
    //
    // Falls back to the local `reprove --program-hash` path if the service
    // does not expose `/v1/programs` or the circuit is not registered.
    let program_hash = match resolve_program_hash_via_service(service_url, circuit) {
        Ok(hash) => hash,
        Err(e) => {
            eprintln!(
                "proving-service: /v1/programs lookup failed ({}), falling back to local reprove --program-hash",
                e
            );
            let executable = format!("{}/{}.executable.json", executables_dir, circuit);
            compute_program_hash(reprove_bin, &executable)?
        }
    };

    let url = format!("{}/v1/jobs", service_url.trim_end_matches('/'));
    let body = serde_json::json!({
        "program_hash": program_hash,
        "arguments": args,
    });
    eprintln!(
        "Generating proof for {} ({} args) via proving-service {}...",
        circuit,
        args.len(),
        service_url
    );

    let submit = http_post_json(&url, &body)
        .map_err(|e| format!("proving-service submit failed: {} (url={})", e, url))?;
    let job_id = submit
        .get("job_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("proving-service: POST {} missing job_id", url))?
        .to_string();

    // Upstream patch ④: phase event — job created on the proving-service,
    // we are about to wait on it.
    let proving_started_at = std::time::Instant::now();
    phase_event!("proving_started", {
        "prover_url": service_url,
        "prover_job_id": &job_id,
        "program_hash": &program_hash,
    });

    let poll_url_base = format!("{}/v1/jobs/{}", service_url.trim_end_matches('/'), job_id);
    // Long-poll cap: PROVING_SERVICE_POLL_CAP × 30 s wait = documented
    // worst-case ceiling. Each call has an independent 35 s client-side
    // timeout so a stalled server can't wedge the CLI.
    //
    // The proving-service's GET /v1/jobs/{id}?wait=N only actually blocks
    // when the client passes `if_state_changed_from=<last-seen-status>`
    // (see services/proving-service/src/registry.rs::long_poll — without
    // the reference state, the handler short-circuits and returns
    // immediately). We track the last status we observed and feed it back
    // on each iteration so 60 iterations × 30 s really is ~30 min of
    // wall time, not ~30 ms of tight polling.
    let mut consecutive_unknown = 0usize;
    let mut last_status: Option<&'static str> = None;
    for _ in 0..PROVING_SERVICE_POLL_CAP {
        let poll_url = match last_status {
            Some(s) => format!("{}?wait=30&if_state_changed_from={}", poll_url_base, s),
            None => format!("{}?wait=30", poll_url_base),
        };
        let resp = http_get_json(&poll_url)
            .map_err(|e| format!("proving-service poll failed: {} (url={})", e, poll_url))?;
        let status = resp
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        match status {
            "done" => {
                let bundle_value = resp.get("proof_bundle").ok_or_else(|| {
                    "proving-service: done response missing proof_bundle".to_string()
                })?;
                let bundle: VerifyProofBundle = serde_json::from_value(bundle_value.clone())
                    .map_err(|e| format!("parse proof bundle: {}", e))?;
                // Upstream patch ④: phase event — proof bundle delivered.
                phase_event!("proving_finished", {
                    "proof_bytes": bundle.proof_bytes.len() as u64,
                    "public_outputs": bundle.output_preimage.len() as u32,
                    "duration_ms": proving_started_at.elapsed().as_millis() as u64,
                });
                eprintln!(
                    "Proof generated: {} KB, {} public outputs",
                    bundle.proof_bytes.len() / 1024,
                    bundle.output_preimage.len()
                );
                return Ok(Proof::Stark {
                    proof_bytes: bundle.proof_bytes,
                    output_preimage: bundle.output_preimage,
                });
            }
            "failed" => {
                let err = resp
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(|m| m.as_str())
                    .unwrap_or("unknown");
                return Err(format!("proving-service reported failure: {}", err));
            }
            "queued" => {
                consecutive_unknown = 0;
                last_status = Some("queued");
                continue;
            }
            "running" => {
                consecutive_unknown = 0;
                last_status = Some("running");
                continue;
            }
            "unknown" => {
                consecutive_unknown += 1;
                if consecutive_unknown >= PROVING_SERVICE_MAX_UNKNOWN {
                    return Err(format!(
                        "proving-service: job {} stuck reporting status=unknown for {} consecutive polls",
                        job_id, consecutive_unknown,
                    ));
                }
                continue;
            }
            other => {
                return Err(format!("proving-service: unknown status '{}'", other));
            }
        }
    }
    Err(format!(
        "proving-service: job {} did not complete within poll budget ({} iterations × 30 s wait)",
        job_id, PROVING_SERVICE_POLL_CAP,
    ))
}

/// Query the proving-service's program registry (`GET /v1/programs`) and
/// return the `program_hash` whose `name` matches `circuit`. The
/// proving-service strips `.executable.json` from the filename stem, so
/// `circuit = "run_shield"` matches a registered program at
/// `…/run_shield.executable.json`.
///
/// This is the preferred way to resolve the hash in daemon / container
/// environments where the CLI does not have access to the cairo
/// executables on disk. Falls through to the caller's `reprove
/// --program-hash` path on any error (network failure, non-2xx, empty
/// result, or unknown circuit).
fn resolve_program_hash_via_service(service_url: &str, circuit: &str) -> Result<String, String> {
    let url = format!("{}/v1/programs", service_url.trim_end_matches('/'));
    let resp = http_get_json(&url).map_err(|e| format!("GET {} failed: {}", url, e))?;
    let programs = resp
        .get("programs")
        .and_then(|v| v.as_array())
        .ok_or_else(|| format!("GET {}: response missing 'programs' array", url))?;
    for prog in programs {
        let name = prog.get("name").and_then(|v| v.as_str()).unwrap_or("");
        if name == circuit {
            let hash = prog
                .get("program_hash")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("GET {}: program {} missing program_hash", url, circuit))?;
            return Ok(hash.to_string());
        }
    }
    Err(format!(
        "proving-service has no registered program named '{}' (found {} programs)",
        circuit,
        programs.len()
    ))
}

fn compute_program_hash(reprove_bin: &str, executable: &str) -> Result<String, String> {
    let out = std::process::Command::new(reprove_bin)
        .arg(executable)
        .arg("--program-hash")
        .output()
        .map_err(|e| format!("reprove --program-hash failed to start: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "reprove --program-hash failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// HTTP JSON POST via `ureq` — the wallet CLI already depends on ureq
/// (see `post_json`, `get_text` above). Adds explicit connect + global
/// timeouts so a stalled proving-service cannot wedge the CLI. Non-2xx
/// responses are surfaced as errors (no retry at this layer — the caller
/// does the long-polling).
fn http_post_json(url: &str, body: &serde_json::Value) -> Result<serde_json::Value, String> {
    let req = ureq::post(url)
        .config()
        .timeout_connect(Some(PROVING_SERVICE_CONNECT_TIMEOUT))
        .timeout_global(Some(PROVING_SERVICE_GLOBAL_TIMEOUT))
        .build();
    let resp = req
        .send_json(body.clone())
        .map_err(|e| format!("HTTP POST error: {}", e))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.into_body().read_to_string().unwrap_or_default();
        return Err(format!("HTTP {}: {}", status, body));
    }
    let mut body = resp.into_body();
    body.with_config()
        .limit(HTTP_JSON_MAX_BYTES)
        .read_json()
        .map_err(|e| format!("parse response: {}", e))
}

/// HTTP JSON GET via `ureq`, with the same timeout discipline as
/// `http_post_json`. Matches the error semantics of upstream's `get_text`
/// so failures surface consistently across the CLI.
fn http_get_json(url: &str) -> Result<serde_json::Value, String> {
    let req = ureq::get(url)
        .config()
        .timeout_connect(Some(PROVING_SERVICE_CONNECT_TIMEOUT))
        .timeout_global(Some(PROVING_SERVICE_GLOBAL_TIMEOUT))
        .build();
    let resp = req.call().map_err(|e| format!("HTTP GET error: {}", e))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.into_body().read_to_string().unwrap_or_default();
        return Err(format!("HTTP {}: {}", status, body));
    }
    let mut body = resp.into_body();
    body.with_config()
        .limit(HTTP_JSON_MAX_BYTES)
        .read_json()
        .map_err(|e| format!("parse response: {}", e))
}

fn persist_wallet_and_make_proof(
    path: &str,
    w: &WalletFile,
    pc: &ProveConfig,
    circuit: &str,
    args: &[String],
) -> Result<Proof, String> {
    save_wallet(path, w)?;
    pc.make_proof(circuit, args)
}

// ═══════════════════════════════════════════════════════════════════════
// Commands
// ═══════════════════════════════════════════════════════════════════════

fn cmd_keygen(path: &str, at_tree_size: Option<u64>) -> Result<(), String> {
    if std::path::Path::new(path).exists() {
        return Err(format!("{} already exists", path));
    }
    let master_sk = random_felt();

    // `at_tree_size` lets the caller skip the historical-commit scan
    // a fresh wallet would otherwise pay on its first sync. A wallet
    // created at tree_size=N has, by definition, received no notes in
    // commits [0..N), so trial-decrypting them is wasted work
    // (5–10 min wallclock on a long-running rollup, while holding
    // the wallet flock). Set `scanned = N` and the first sync only
    // covers [N..current_tree_size). The usize cast is bounded by the
    // commitment-tree depth (currently 2^32-class, fits in usize).
    let scanned = at_tree_size
        .map(|n| usize::try_from(n).unwrap_or(usize::MAX))
        .unwrap_or(0);

    let w = WalletFile {
        master_sk,
        addresses: vec![],
        addr_counter: 0,
        notes: vec![],
        scanned,
        ots_key_indices: std::collections::HashMap::new(),
        pending_spends: vec![],
        pending_deposits: vec![],
        deposit_nonce: 0,
    };
    save_wallet(path, &w)?;
    // Upstream patch ①.
    user_out!(
        json: {
            "created" => true,
            "path" => path,
            "scanned" => scanned,
        },
        human: "Wallet created: {} (scanned cursor: {})", path, scanned
    );
    Ok(())
}

fn cmd_address(path: &str) -> Result<(), String> {
    let mut w = load_wallet(path)?;
    let (state, addr) = w.next_address()?;

    save_wallet(path, &w)?;
    // Upstream patch ①.
    user_out!(
        json: {
            "index" => state.index,
            "address" => serde_json::to_value(&addr).unwrap_or(serde_json::Value::Null),
        },
        human: "Address #{}",
        state.index
    );
    if !json_mode() {
        println!("{}", serde_json::to_string_pretty(&addr).unwrap());
    }
    Ok(())
}

/// One row of the per-address balance breakdown. `balance` counts
/// every locally-tracked note bound to this address (including notes
/// whose spend op is in flight). `available` excludes notes whose
/// nullifiers appear in `pending_spends` so the UI can render
/// "spendable now" honestly. `notes` is the raw count of tracked
/// notes for this address — useful for the "N notes — aggregated
/// total" hover the UI already shows for the wallet-wide total.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct AddressEntry {
    index: u32,
    address: PaymentAddress,
    balance: u64,
    available: u64,
    notes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct AddressBreakdown {
    addresses: Vec<AddressEntry>,
    total: u64,
    total_available: u64,
    address_count: u32,
}

/// Pure read-only computation of the per-address balance breakdown.
/// Pulled out of `cmd_addresses` so unit tests can exercise it
/// directly without going through `user_out!` / stdout capture.
fn compute_address_breakdown(w: &WalletFile) -> AddressBreakdown {
    let pending = w.pending_nullifier_set();
    let mut totals_balance: std::collections::HashMap<u32, u64> = std::collections::HashMap::new();
    let mut totals_available: std::collections::HashMap<u32, u64> =
        std::collections::HashMap::new();
    let mut counts: std::collections::HashMap<u32, u32> = std::collections::HashMap::new();
    for note in &w.notes {
        *counts.entry(note.addr_index).or_default() += 1;
        if note.asset_id == ASSET_TEZ {
            let bal = totals_balance.entry(note.addr_index).or_default();
            *bal = bal.saturating_add(note.v);
            if !pending.contains(&note_nullifier(note)) {
                let avail = totals_available.entry(note.addr_index).or_default();
                *avail = avail.saturating_add(note.v);
            }
        }
    }

    let acc = w.account();
    let mut entries = Vec::with_capacity(w.addresses.len());
    let mut total: u128 = 0;
    let mut total_available: u128 = 0;
    for state in &w.addresses {
        let (ek_v, _, ek_d, _) = derive_kem_keys(&acc.incoming_seed, state.index);
        let address = state.payment_address(&ek_v, &ek_d);
        let bal = *totals_balance.get(&state.index).unwrap_or(&0);
        let avail = *totals_available.get(&state.index).unwrap_or(&0);
        let n = *counts.get(&state.index).unwrap_or(&0);
        total = total.saturating_add(bal as u128);
        total_available = total_available.saturating_add(avail as u128);
        entries.push(AddressEntry {
            index: state.index,
            address,
            balance: bal,
            available: avail,
            notes: n,
        });
    }
    AddressBreakdown {
        address_count: w.addresses.len() as u32,
        addresses: entries,
        total: total.min(u64::MAX as u128) as u64,
        total_available: total_available.min(u64::MAX as u128) as u64,
    }
}

/// List every address derived so far (i.e. every entry in
/// `wallet.addresses`) along with the private balance bound to that
/// address. The balance for address `j` is the sum of `note.v` for all
/// notes with `note.addr_index == j`; pending spends (notes whose
/// nullifiers appear in `pending_spends`) are excluded from `available`
/// but still counted in `balance` so the user can reconcile what's
/// in-flight.
///
/// Read-only; does not mutate the wallet file. Designed to be called
/// from the daemon's `/api/wallet/addresses` endpoint without taking
/// the wallet lock — the wallet is loaded, summed, then dropped.
fn cmd_addresses(path: &str) -> Result<(), String> {
    let w = load_wallet(path)?;
    let report = compute_address_breakdown(&w);
    let addresses_json = serde_json::to_value(&report.addresses).unwrap_or(serde_json::Value::Null);
    user_out!(
        json: {
            "addresses" => addresses_json,
            "total" => report.total,
            "total_available" => report.total_available,
            "address_count" => report.address_count,
        },
        human: "{} address(es), total {} (available {})",
        report.address_count, report.total, report.total_available
    );
    if !json_mode() {
        for entry in &report.addresses {
            println!(
                "  #{}  balance={}  available={}  notes={}",
                entry.index, entry.balance, entry.available, entry.notes
            );
        }
    }
    Ok(())
}

fn write_json_stdout_or_file<T: Serialize>(value: &T, out: Option<&str>) -> Result<(), String> {
    let data = serde_json::to_string_pretty(value).map_err(|e| format!("serialize json: {}", e))?;
    if let Some(path) = out {
        save_private_json(path, value, "export")?;
        // Upstream patch ①.
        user_out!(
            json: {
                "wrote" => true,
                "path" => path,
            },
            human: "Wrote {}", path
        );
    } else if json_mode() {
        // When --json is set and no --out is given, surface the exported
        // material inline under `content`.
        let value = serde_json::to_value(value).map_err(|e| format!("serialize json: {}", e))?;
        user_json_put("wrote", serde_json::Value::Bool(false));
        user_json_put("content", value);
    } else {
        println!("{data}");
    }
    Ok(())
}

fn cmd_export_detect(path: &str, out: Option<&str>) -> Result<(), String> {
    let w = load_wallet(path)?;
    // Export detection root only: holder can derive per-address dk_d_j
    // for known address indices, but cannot decrypt memos or spend.
    let exported = WatchKeyMaterial::from_detect_wallet(&w);
    write_json_stdout_or_file(&exported, out)
}

fn cmd_export_view(path: &str, out: Option<&str>) -> Result<(), String> {
    let w = load_wallet(path)?;
    // Export incoming_seed plus public address metadata so delegated viewers
    // can decrypt and validate incoming notes without spend authority.
    let exported = WatchKeyMaterial::from_view_wallet(&w);
    write_json_stdout_or_file(&exported, out)
}

fn cmd_export_outgoing(path: &str, out: Option<&str>) -> Result<(), String> {
    let w = load_wallet(path)?;
    // Export outgoing_seed only: holder can recover sender-encrypted output metadata,
    // but cannot detect incoming notes or spend.
    let exported = WatchKeyMaterial::from_outgoing_wallet(&w);
    write_json_stdout_or_file(&exported, out)
}

fn load_watch_material(path: &str) -> Result<WatchKeyMaterial, String> {
    load_private_json(path, "watch material")
}

fn cmd_watch_init(path: &str, material_path: &str, force: bool) -> Result<(), String> {
    let output_path = Path::new(path);
    if output_path.exists() && !force {
        return Err(format!(
            "watch wallet {} already exists; pass --force to overwrite",
            path
        ));
    }
    let material = load_watch_material(material_path)?;
    let watch = WatchWalletFile::from_material(material);
    save_watch_wallet(path, &watch)?;
    // Upstream patch ①.
    user_out!(
        json: {
            "created" => true,
            "path" => path,
        },
        human: "Watch wallet created: {}", path
    );
    Ok(())
}

fn sync_watch_wallet_once(path: &str, profile: &ZoneProfile) -> Result<WatchSyncSummary, String> {
    let mut watch = load_watch_wallet(path)?;
    let cursor = match &watch {
        WatchWalletFile::Detect { scanned, .. }
        | WatchWalletFile::View { scanned, .. }
        | WatchWalletFile::Outgoing { scanned, .. } => *scanned,
    };
    let zone = zone::zone_state(profile);
    let feed = (|| {
        let block = zone.head()?;
        set_known_assets(&zone.assets(block)?);
        zone.notes_since(block, cursor, usize::MAX)
    })()
    .map_err(|e| {
        format!(
            "watch sync failed: {}. Run `tzel-wallet --wallet {} profile show` to confirm the saved zone profile.",
            e, path
        )
    })?;
    let summary = apply_watch_feed(&mut watch, &feed);
    save_watch_wallet(path, &watch)?;
    Ok(summary)
}

fn cmd_watch_sync(path: &str, profile: &ZoneProfile) -> Result<(), String> {
    let summary = sync_watch_wallet_once(path, profile)?;
    let watch = load_watch_wallet(path)?;
    let status = watch.status();
    // Upstream patch ①: consolidate the mode-specific prints into a single
    // JSON object while preserving the original human text for each mode.
    if json_mode() {
        user_json_put("found", serde_json::json!(summary.found));
        user_json_put("next_cursor", serde_json::json!(summary.next_cursor));
        user_json_put(
            "status",
            serde_json::to_value(&status).unwrap_or(serde_json::Value::Null),
        );
        match status.mode {
            "detect" => eprintln!(
                "Watch sync: {} new candidate matches, cursor={}, tracked={}, mode={}",
                summary.found, status.scanned, status.tracked, status.mode
            ),
            "view" => eprintln!(
                "Watch sync: {} new validated notes, cursor={}, tracked={}, incoming_total={}, spend_status={}",
                summary.found,
                status.scanned,
                status.tracked,
                status.incoming_total,
                status.spend_status
            ),
            "outgoing" => eprintln!(
                "Watch sync: {} new outgoing notes, cursor={}, tracked={}, outgoing_total={}, spend_status={}",
                summary.found,
                status.scanned,
                status.tracked,
                status.outgoing_total,
                status.spend_status
            ),
            _ => eprintln!(
                "Watch sync: {} new records, cursor={}, tracked={}",
                summary.found, status.scanned, status.tracked
            ),
        }
    } else {
        match status.mode {
            "detect" => println!(
                "Watch sync: {} new candidate matches, cursor={}, tracked={}, mode={}",
                summary.found, status.scanned, status.tracked, status.mode
            ),
            "view" => println!(
                "Watch sync: {} new validated notes, cursor={}, tracked={}, incoming_total={}, spend_status={}",
                summary.found,
                status.scanned,
                status.tracked,
                status.incoming_total,
                status.spend_status
            ),
            "outgoing" => println!(
                "Watch sync: {} new outgoing notes, cursor={}, tracked={}, outgoing_total={}, spend_status={}",
                summary.found,
                status.scanned,
                status.tracked,
                status.outgoing_total,
                status.spend_status
            ),
            _ => println!(
                "Watch sync: {} new records, cursor={}, tracked={}",
                summary.found, status.scanned, status.tracked
            ),
        }
    }
    Ok(())
}

fn cmd_watch_sync_watch(
    path: &str,
    profile: &ZoneProfile,
    interval_secs: u64,
) -> Result<(), String> {
    loop {
        cmd_watch_sync(path, profile)?;
        std::thread::sleep(std::time::Duration::from_secs(interval_secs.max(1)));
    }
}

fn cmd_watch_show(path: &str) -> Result<(), String> {
    let watch = load_watch_wallet(path)?;
    let status = watch.status();
    if json_mode() {
        // Upstream patch ①.
        user_json_put(
            "status",
            serde_json::to_value(&status).unwrap_or(serde_json::Value::Null),
        );
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(&status)
                .map_err(|e| format!("serialize watch status: {}", e))?
        );
    }
    Ok(())
}

fn run_watch_wallet(path: &str, cmd: UserWatchCmd) -> Result<(), String> {
    match cmd {
        UserWatchCmd::Init { material, force } => cmd_watch_init(path, &material, force),
        UserWatchCmd::Sync {
            watch,
            interval_secs,
        } => {
            let profile = load_required_network_profile(path)?;
            if watch {
                cmd_watch_sync_watch(path, &profile, interval_secs)
            } else {
                cmd_watch_sync(path, &profile)
            }
        }
        UserWatchCmd::Show => cmd_watch_show(path),
    }
}

fn detect_service_status(path: &str) -> Result<WatchWalletStatus, String> {
    Ok(load_watch_wallet(path)?.status())
}

fn detect_service_sync_once(path: &str, profile: &ZoneProfile) -> Result<WatchSyncSummary, String> {
    let _lock = acquire_wallet_lock(path)?;
    sync_watch_wallet_once(path, profile)
}

pub fn run_detection_service_once(
    path: &str,
) -> Result<(WatchWalletStatus, WatchSyncSummary), String> {
    let profile = load_required_network_profile(path)?;
    let summary = detect_service_sync_once(path, &profile)?;
    let status = detect_service_status(path)?;
    Ok((status, summary))
}

pub fn load_detection_service_status(path: &str) -> Result<WatchWalletStatus, String> {
    detect_service_status(path)
}

pub fn validate_detection_service_wallet(path: &str) -> Result<(), String> {
    match load_watch_wallet(path)? {
        WatchWalletFile::Detect { .. }
        | WatchWalletFile::View { .. }
        | WatchWalletFile::Outgoing { .. } => {}
    }
    Ok(())
}

/// Fetch each tracked deposit pool's current balance from the demo
/// HTTP ledger. Returns a sparse map keyed by `(asset_id, pubkey_hash)`;
/// pools with no recorded balance are absent. The demo HTTP ledger's
/// /deposits/balance endpoint is tez-only by construction (it backs a
/// single-asset toy), so non-tez pending entries silently report
/// absent. Production callers route through `load_pool_balances` on
/// the zone instead.
fn fetch_pool_balances_http(
    ledger: &str,
    pending: &[PendingDeposit],
) -> Result<std::collections::HashMap<(F, F), u64>, String> {
    let mut map: std::collections::HashMap<(F, F), u64> = std::collections::HashMap::new();
    let mut seen: std::collections::HashSet<(F, F)> = std::collections::HashSet::new();
    for p in pending {
        let key = (p.asset_id, p.pubkey_hash);
        if !seen.insert(key) {
            continue;
        }
        if p.asset_id != ASSET_TEZ {
            // The demo HTTP ledger's /deposits/balance endpoint is
            // tez-only by construction. Earlier drafts silently
            // skipped non-tez entries, but that left an FA2
            // PendingDeposit absent from the returned map. The
            // downstream prune predicate then reads `absent → 0 →
            // drained_on_chain = true`, so any FA2 PendingDeposit
            // whose recipient cm had been observed in the feed got
            // silently pruned while still funded on-chain. Refuse
            // explicitly so the caller routes through the real
            // zone (`load_pool_balances`) instead.
            return Err(format!(
                "cmd_scan / fetch_pool_balances_http is tez-only (the demo HTTP \
                 ledger doesn't expose FA2 pool balances) but wallet has a \
                 non-tez PendingDeposit (asset_id {}, pubkey_hash {}). Use \
                 `tzel-wallet sync` instead, which reads the zone's \
                 asset-aware pool state.",
                hex::encode(p.asset_id),
                hex::encode(p.pubkey_hash),
            ));
        }
        let url = format!(
            "{}/deposits/balance?pubkey_hash={}",
            ledger,
            hex::encode(p.pubkey_hash)
        );
        #[derive(serde::Deserialize)]
        struct BalanceBody {
            balance: u64,
        }
        // Treat 404 / missing keys as "no pool yet"; surface other errors.
        match get_json::<BalanceBody>(&url) {
            Ok(body) => {
                map.insert(key, body.balance);
            }
            Err(e) if e.contains("404") => {}
            Err(e) => return Err(e),
        }
    }
    Ok(map)
}

fn cmd_scan(path: &str, ledger: &str) -> Result<(), String> {
    let mut w = load_wallet(path)?;

    let url = format!("{}/notes?cursor={}", ledger, w.scanned);
    let feed: NotesFeedResp = get_json(&url)?;
    let nf_resp: NullifiersResp = get_json(&format!("{}/nullifiers", ledger))?;
    let pool_balances = fetch_pool_balances_http(ledger, &w.pending_deposits)?;
    let summary = apply_scan_feed(&mut w, &feed, nf_resp.nullifiers, &pool_balances);
    save_wallet(path, &w)?;
    println!(
        "Scanned: {} new notes found, {} spent removed, balance={}",
        summary.found,
        summary.spent,
        w.available_balance()
    );
    if !summary.pool_balances.is_empty() {
        println!("Deposit pools:");
        for ((asset_id, pubkey_hash), balance) in &summary.pool_balances {
            let label = if *asset_id == ASSET_TEZ {
                "tez".to_string()
            } else {
                hex::encode(asset_id)
            };
            println!(
                "  pool [{}] {} = {}",
                label,
                pubkey_hash_hex(pubkey_hash),
                balance
            );
        }
    }
    Ok(())
}

struct ScanSummary {
    found: usize,
    spent: usize,
    confirmed_pending: usize,
    /// Snapshot of each known pool's current kernel-side balance,
    /// keyed by `(asset_id, pubkey_hash)`.
    pool_balances: std::collections::HashMap<(F, F), u64>,
    /// Number of `PendingDeposit` entries pruned because their
    /// `shielded_cm` was observed as a tree leaf this round.
    pruned_drained_pools: usize,
}

fn apply_scan_feed(
    w: &mut WalletFile,
    feed: &NotesFeedResp,
    nullifiers: impl IntoIterator<Item = F>,
    pool_balances: &std::collections::HashMap<(F, F), u64>,
) -> ScanSummary {
    let mut found = 0usize;
    let mut known_notes: std::collections::HashSet<(usize, F)> =
        w.notes.iter().map(|n| (n.index, n.cm)).collect();

    // FrodoKEM-976 trial-decrypt is ~5-6 ms per attempt × |addresses| per memo,
    // and the loop is embarrassingly parallel: `try_recover_note` only reads
    // `&self`, the `master_sk` and address list don't change inside this
    // call, and recovered `Note` values are independent. We hand the
    // per-memo recovery off to rayon's default thread pool here, then merge
    // sequentially below to preserve the deterministic
    // `println!`-then-push order the existing test suite relies on.
    use rayon::prelude::*;
    let scanner = w.note_scanner();
    let recovered: Vec<Option<Note>> = feed
        .notes
        .par_iter()
        .map(|nm| scanner.try_recover(nm))
        .collect();

    for note in recovered.into_iter().flatten() {
        if known_notes.insert((note.index, note.cm)) {
            println!(
                "  found: v={} cm={} index={}",
                note.v,
                short(&note.cm),
                note.index
            );
            w.notes.push(note);
            found += 1;
        }
    }

    // Build the cumulative known-cm set BEFORE the nullifier-driven
    // note prune. We merge two sources:
    //   * `w.notes` (after this round's recovery, before nullifier
    //     pruning) — every shield/transfer/unshield output cm the
    //     wallet has ever recovered. Cumulative across syncs, which
    //     handles "user runs sync twice and only the first contained
    //     the cm" and "user multi-stage drains a pool, sync 2 only
    //     contains cm2 but cm1 was absorbed in sync 1".
    //   * `feed.notes` — defensively covers cms in this round's feed
    //     that the wallet didn't recover (e.g., wallet restored
    //     without the kem keys for the recipient address).
    // Building before nullifier pruning matters because a shielded cm
    // that has since been spent would otherwise drop out of `w.notes`
    // and leave the `PendingDeposit` pinned forever.
    let mut known_cms: std::collections::HashSet<F> = w.notes.iter().map(|n| n.cm).collect();
    known_cms.extend(feed.notes.iter().map(|nm| nm.cm));

    let nf_set: std::collections::HashSet<F> = nullifiers.into_iter().collect();
    let before = w.notes.len();
    w.notes.retain(|n| !nf_set.contains(&note_nullifier(n)));
    let spent = before - w.notes.len();
    let before_pending = w.pending_spends.len();
    w.pending_spends
        .retain(|pending| !pending.nullifiers.iter().all(|nf| nf_set.contains(nf)));

    // Prune `PendingDeposit` entries whose recipient note has been
    // seen on chain (any of the wallet's shielded cms appears in the
    // cumulative known-cm set above) AND whose pool now reads zero
    // balance. Until both signals align, the entry stays around so a
    // wallet that ran shield but never re-synced still has the
    // metadata it needs.
    let before_pools = w.pending_deposits.len();
    w.pending_deposits.retain(|p| {
        let drained_on_chain = pool_balances
            .get(&(p.asset_id, p.pubkey_hash))
            .copied()
            .unwrap_or(0)
            == 0;
        let cm_observed = p
            .shielded_cm
            .as_ref()
            .map(|cm| known_cms.contains(cm))
            .unwrap_or(false);
        !(drained_on_chain && cm_observed)
    });
    let pruned_drained_pools = before_pools - w.pending_deposits.len();

    w.scanned = feed.next_cursor;
    ScanSummary {
        found,
        spent,
        confirmed_pending: before_pending - w.pending_spends.len(),
        pool_balances: pool_balances.clone(),
        pruned_drained_pools,
    }
}

/// Cooperative-yield sync: process the feed for one batch of commits
/// (recover-only, no nullifier prune, no pending-pool prune). Pushes any
/// newly-recovered notes into `w.notes` and advances `w.scanned` to
/// `feed.next_cursor`. The full prune step is deferred to
/// `apply_scan_feed_finalize` after the loop completes — that way each
/// intermediate `save_wallet` lands a self-consistent file the next sync
/// resumes from, while the prune still sees the cumulative cm set.
///
/// Returns the number of newly-recovered notes for the running tally and
/// extends `seen_cms` with every cm in this batch (including unrecovered
/// ones — see the cumulative-known-cm comment in `apply_scan_feed` for
/// why that defensive cm set matters).
fn apply_scan_feed_recover_batch(
    w: &mut WalletFile,
    feed: &NotesFeedResp,
    seen_cms: &mut Vec<F>,
) -> usize {
    use rayon::prelude::*;

    // Extend `seen_cms` with every cm in this batch (recoverable or not).
    // The defensive cm set matters for the finalize-pin fix from PR #24's
    // audit — see the cumulative-known-cm rationale in `apply_scan_feed`.
    seen_cms.extend(feed.notes.iter().map(|nm| nm.cm));

    // FrodoKEM-976 trial-decrypt is ~5-6 ms per attempt × |addresses| per
    // memo. `try_recover_note` only reads `&self` on the wallet; the
    // master_sk and address list don't change inside this call; recovered
    // notes are independent. Hand the per-memo recovery off to rayon's
    // default thread pool here, then merge sequentially below to preserve
    // the deterministic `println!`-then-push order the test suite relies
    // on.
    //
    // Pre-fix B2: this loop was sequential, which meant the rayon par_iter
    // in `apply_scan_feed` (the legacy `cmd_scan` entrypoint) was the only
    // parallel-decrypt site — and `cmd_scan` is dead code in the
    // cooperative-yield era. The "M=auto decrypt" banner emitted by
    // `cmd_sync` was a lie until this `par_iter` landed.
    let scanner = w.note_scanner();
    let recovered: Vec<Option<Note>> = feed
        .notes
        .par_iter()
        .map(|nm| scanner.try_recover(nm))
        .collect();

    let mut known_notes: std::collections::HashSet<(usize, F)> =
        w.notes.iter().map(|n| (n.index, n.cm)).collect();
    let mut found = 0usize;
    for note in recovered.into_iter().flatten() {
        if known_notes.insert((note.index, note.cm)) {
            println!(
                "  found: v={} cm={} index={}",
                note.v,
                short(&note.cm),
                note.index
            );
            w.notes.push(note);
            found += 1;
        }
    }
    w.scanned = feed.next_cursor;
    found
}

/// Final pass after batched scanning: applies the nullifier prune and the
/// pending-pool prune using the cumulative `seen_cms` accumulated across
/// every batch, plus the wallet's own running `w.notes` set. Mirrors the
/// post-recovery half of `apply_scan_feed`.
fn apply_scan_feed_finalize(
    w: &mut WalletFile,
    seen_cms: &[F],
    nullifiers: impl IntoIterator<Item = F>,
    pool_balances: &std::collections::HashMap<(F, F), u64>,
) -> ScanSummary {
    let mut known_cms: std::collections::HashSet<F> = w.notes.iter().map(|n| n.cm).collect();
    known_cms.extend(seen_cms.iter().copied());

    let nf_set: std::collections::HashSet<F> = nullifiers.into_iter().collect();
    let before = w.notes.len();
    w.notes.retain(|n| !nf_set.contains(&note_nullifier(n)));
    let spent = before - w.notes.len();
    let before_pending = w.pending_spends.len();
    w.pending_spends
        .retain(|pending| !pending.nullifiers.iter().all(|nf| nf_set.contains(nf)));

    let before_pools = w.pending_deposits.len();
    w.pending_deposits.retain(|p| {
        let drained_on_chain = pool_balances
            .get(&(p.asset_id, p.pubkey_hash))
            .copied()
            .unwrap_or(0)
            == 0;
        let cm_observed = p
            .shielded_cm
            .as_ref()
            .map(|cm| known_cms.contains(cm))
            .unwrap_or(false);
        !(drained_on_chain && cm_observed)
    });
    let pruned_drained_pools = before_pools - w.pending_deposits.len();

    ScanSummary {
        // `found` is tallied by the caller across all batches.
        found: 0,
        spent,
        confirmed_pending: before_pending - w.pending_spends.len(),
        pool_balances: pool_balances.clone(),
        pruned_drained_pools,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::OnceLock;

    fn allow_full_auth_rebuild<T>(f: impl FnOnce() -> T) -> T {
        let guard = FULL_AUTH_REBUILD_TEST_GUARD
            .get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .expect("full LMS rebuild guard should lock");
        ALLOW_FULL_AUTH_REBUILD_IN_TESTS.store(true, std::sync::atomic::Ordering::SeqCst);
        let result = f();
        ALLOW_FULL_AUTH_REBUILD_IN_TESTS.store(false, std::sync::atomic::Ordering::SeqCst);
        drop(guard);
        result
    }

    /// A zone in memory, served over JSON-RPC by [`spawn_mock_zone`].
    /// Note `i` lands in block `i + 1`, one operation per block.
    #[derive(Clone, Default)]
    pub(super) struct MockZone {
        /// Published notes (`cm || enc`) and their commitments.
        pub notes: Vec<Vec<u8>>,
        pub cms: Vec<F>,
        /// Blocks whose receipts cannot be read.
        pub failing_blocks: std::collections::HashSet<u64>,
        pub nullifiers: std::collections::HashSet<F>,
        pub pools: HashMap<(F, F), u64>,
        pub assets: Vec<F>,
        pub auth_domain: F,
    }

    impl MockZone {
        pub(super) fn push_note(&mut self, nm: &NoteMemo) {
            self.cms.push(nm.cm);
            self.notes.push(
                canonical_wire::encode_published_note(&nm.cm, &nm.enc)
                    .expect("published note encodes"),
            );
        }

        fn head(&self) -> u64 {
            self.notes.len() as u64 + 1
        }

        fn value(&self, key: &str, block: u64) -> Result<Option<Vec<u8>>, String> {
            let n = self.notes.len() as u64;
            let size = block.min(n);
            if key == zone::path::AUTH_DOMAIN {
                return Ok(Some(self.auth_domain.to_vec()));
            }
            if key == zone::path::TREE_SIZE {
                return Ok(Some(size.to_le_bytes().to_vec()));
            }
            if key == zone::path::TREE_ROOT {
                let tree = MerkleTree::from_leaves(self.cms[..size as usize].to_vec());
                return Ok(Some(tree.root().to_vec()));
            }
            if key == zone::path::RECEIPTS {
                if self.failing_blocks.contains(&block) {
                    return Err(format!("receipts of block {} are unavailable", block));
                }
                let receipts = if block >= 1 && block <= n {
                    let i = (block - 1) as usize;
                    vec![(block - 1, vec![self.notes[i].clone()], vec![])]
                } else {
                    vec![]
                };
                return Ok(Some(zone::encode_receipts(&receipts)));
            }
            for i in 0..size {
                if key == zone::path::leaf(i) {
                    return Ok(Some(self.cms[i as usize].to_vec()));
                }
            }
            for nf in &self.nullifiers {
                if key == zone::path::nullifier(nf) {
                    return Ok(Some(vec![]));
                }
            }
            for ((asset, pkh), balance) in &self.pools {
                if key == zone::path::pool(asset, pkh) {
                    return Ok(Some(u128::from(*balance).to_le_bytes().to_vec()));
                }
            }
            Ok(None)
        }

        fn answer(&self, request: &serde_json::Value) -> serde_json::Value {
            let id = request
                .get("id")
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            let method = request.get("method").and_then(|m| m.as_str()).unwrap_or("");
            let params = request.get("params").cloned().unwrap_or_default();
            let block = params
                .get(1)
                .and_then(|b| b.as_str())
                .and_then(|b| b.strip_prefix("0x"))
                .and_then(|b| u64::from_str_radix(b, 16).ok())
                .unwrap_or_else(|| self.head());
            let key = params.get(0).and_then(|k| k.as_str()).unwrap_or("");
            let result: Result<serde_json::Value, String> = match method {
                "eth_blockNumber" => Ok(serde_json::json!(format!("0x{:x}", self.head()))),
                "eth_getBlockByNumber" => Ok(serde_json::json!({"baseFeePerGas": "0x3b9aca00"})),
                "stateValue" => self.value(key, block).map(|v| match v {
                    Some(v) => serde_json::json!(format!("0x{}", hex::encode(v))),
                    None => serde_json::Value::Null,
                }),
                "stateSubkeys" if key == zone::path::ASSETS => Ok(serde_json::json!(self
                    .assets
                    .iter()
                    .map(hex::encode)
                    .collect::<Vec<_>>())),
                "stateSubkeys" => Ok(serde_json::json!([])),
                other => Err(format!("unknown method {}", other)),
            };
            match result {
                Ok(r) => serde_json::json!({"jsonrpc": "2.0", "id": id, "result": r}),
                Err(e) => serde_json::json!({
                    "jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": e}
                }),
            }
        }
    }

    /// Serve `zone` over JSON-RPC on a local port; the endpoint URL.
    pub(super) fn spawn_mock_zone(zone: MockZone) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock zone");
        let addr = listener.local_addr().expect("mock zone local addr");
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut data = Vec::new();
                let mut buffer = [0u8; 65536];
                let body = loop {
                    let read = match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => break None,
                        Ok(read) => read,
                    };
                    data.extend_from_slice(&buffer[..read]);
                    let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let head = String::from_utf8_lossy(&data[..end]).to_ascii_lowercase();
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    if data.len() >= end + 4 + len {
                        break Some(data[end + 4..end + 4 + len].to_vec());
                    }
                };
                let Some(body) = body else { continue };
                let request: serde_json::Value =
                    serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
                let answer = match &request {
                    serde_json::Value::Array(batch) => {
                        serde_json::Value::Array(batch.iter().map(|r| zone.answer(r)).collect())
                    }
                    single => zone.answer(single),
                };
                let body = answer.to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        format!("http://{}", addr)
    }

    pub(super) fn zone_profile_for_url(base_url: &str) -> ZoneProfile {
        let wallet = test_wallet(1);
        ZoneProfile {
            network: zone::ZONE_NETWORK.into(),
            rpc_url: base_url.into(),
            state_rpc_url: None,
            producer_fee: 1,
            producer_address: payment_address_for_wallet_address(&wallet, 0),
            fee_margin_percent: 150,
            dal: None,
        }
    }

    fn rebuild_address_state(master_sk: &F, j: u32, next_ots_index: u32) -> WalletAddressState {
        let acc = derive_account(master_sk);
        let d_j = derive_address(&acc.incoming_seed, j);
        let ask_j = derive_ask(&acc.ask_base, j);
        let auth_pub_seed = derive_auth_pub_seed(&ask_j);
        let (bds, auth_root) = AuthBdsState::from_index(&ask_j, &auth_pub_seed, next_ots_index)
            .expect("fixture LMS rebuild should succeed");
        let nk_spend = derive_nk_spend(&acc.nk, &d_j);
        let nk_tag = derive_nk_tag(&nk_spend);

        WalletAddressState {
            index: j,
            d_j,
            auth_root,
            auth_pub_seed,
            nk_tag,
            bds,
        }
    }

    fn base_wallet_fixture_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("testdata")
            .join("base_wallet_bds.json")
    }

    /// Rebuilds the checked-in wallet fixture (three addresses, full LMS
    /// auth trees) and compares it with the file. Set
    /// `TZEL_WRITE_WALLET_FIXTURE=1` to rewrite the file instead.
    #[test]
    #[ignore = "full-tree LMS/BDS rebuilds used to validate or regenerate the checked-in wallet fixture"]
    fn test_base_wallet_bds_fixture_matches_rebuild() {
        let path = base_wallet_fixture_path();
        let master_sk = {
            let mut sk = ZERO;
            sk[0] = 0x42;
            sk
        };
        let addresses: Vec<WalletAddressState> = allow_full_auth_rebuild(|| {
            (0..3)
                .map(|j| rebuild_address_state(&master_sk, j, 0))
                .collect()
        });
        let rebuilt = WalletFile {
            master_sk,
            addresses,
            addr_counter: 3,
            notes: vec![],
            scanned: 0,
            ots_key_indices: (0..3).map(|j| (j, 0)).collect(),
            pending_spends: vec![],
            pending_deposits: vec![],
            deposit_nonce: 0,
        };
        if std::env::var_os("TZEL_WRITE_WALLET_FIXTURE").is_some() {
            let mut json = serde_json::to_string_pretty(&rebuilt).expect("fixture encode");
            json.push('\n');
            std::fs::write(&path, json).expect("fixture write");
            return;
        }
        let fixture: WalletFile =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("fixture read"))
                .expect("fixture parse");
        assert_eq!(
            serde_json::to_value(&fixture).unwrap(),
            serde_json::to_value(&rebuilt).unwrap()
        );
    }

    fn base_test_wallet() -> &'static WalletFile {
        static BASE: OnceLock<WalletFile> = OnceLock::new();
        BASE.get_or_init(|| {
            let path = base_wallet_fixture_path();
            serde_json::from_str(&std::fs::read_to_string(&path).expect("fixture read"))
                .expect("fixture parse")
        })
    }

    fn small_subtree_root(ask_j: &F, pub_seed: &F, start_idx: u32, height: u32) -> F {
        if height == 0 {
            return auth_leaf_hash(ask_j, start_idx);
        }
        let half = 1u32 << (height - 1);
        let left = small_subtree_root(ask_j, pub_seed, start_idx, height - 1);
        let right = small_subtree_root(ask_j, pub_seed, start_idx + half, height - 1);
        auth_tree_node_hash(pub_seed, height - 1, start_idx >> height, &left, &right)
    }

    pub(super) fn test_wallet(addr_counter: u32) -> WalletFile {
        let base = base_test_wallet();
        let cached = std::cmp::min(addr_counter as usize, base.addresses.len());
        let mut wallet = WalletFile {
            master_sk: base.master_sk,
            addresses: base.addresses[..cached].to_vec(),
            addr_counter,
            notes: vec![],
            scanned: 0,
            ots_key_indices: std::collections::HashMap::new(),
            pending_spends: vec![],
            pending_deposits: vec![],
            deposit_nonce: 0,
        };
        if addr_counter as usize > cached {
            wallet
                .materialize_addresses()
                .expect("test wallet address materialization should succeed");
        }
        wallet
    }

    fn wallet_with_single_note(note_value: u64) -> (WalletFile, F) {
        let mut w = test_wallet(1);
        let addr = w.addresses[0].clone();
        let acc = w.account();
        let nk_sp = derive_nk_spend(&acc.nk, &addr.d_j);
        let nk_tg = derive_nk_tag(&nk_sp);
        let otag = owner_tag(&addr.auth_root, &addr.auth_pub_seed, &nk_tg);
        let rseed = random_felt();
        let rcm = derive_rcm(&rseed);
        let cm = commit(&addr.d_j, note_value, &ASSET_TEZ, &rcm, &otag);
        w.notes.push(Note {
            nk_spend: nk_sp,
            nk_tag: nk_tg,
            auth_root: addr.auth_root,
            d_j: addr.d_j,
            v: note_value,
            rseed,
            cm,
            index: 0,
            addr_index: 0,
            asset_id: ASSET_TEZ,
        });
        (w, cm)
    }

    pub(super) fn note_memo_for_wallet_address(
        w: &WalletFile,
        j: u32,
        value: u64,
        rseed: F,
        memo: Option<&[u8]>,
    ) -> NoteMemo {
        note_memo_for_wallet_address_with_asset(w, j, value, rseed, memo, &ASSET_TEZ)
    }

    /// Construct a NoteMemo whose commitment is computed against an
    /// arbitrary `asset_id`. Used by the FA2 watcher-recovery
    /// regression tests to prove that view/outgoing watchers
    /// correctly handle non-tez notes.
    pub(super) fn note_memo_for_wallet_address_with_asset(
        w: &WalletFile,
        j: u32,
        value: u64,
        rseed: F,
        memo: Option<&[u8]>,
        asset_id: &F,
    ) -> NoteMemo {
        let acc = w.account();
        let addr = &w.addresses[j as usize];
        let nk_sp = derive_nk_spend(&acc.nk, &addr.d_j);
        let nk_tg = derive_nk_tag(&nk_sp);
        let otag = owner_tag(&addr.auth_root, &addr.auth_pub_seed, &nk_tg);
        let rcm = derive_rcm(&rseed);
        let cm = commit(&addr.d_j, value, asset_id, &rcm, &otag);
        let (ek_v, _, ek_d, _) = w.kem_keys(j);
        let enc = encrypt_note(value, &rseed, memo, &ek_v, &ek_d);
        NoteMemo { index: 0, cm, enc }
    }

    fn wallet_note_for_address(w: &WalletFile, j: u32, value: u64, rseed: F, index: usize) -> Note {
        let acc = w.account();
        let addr = &w.addresses[j as usize];
        let nk_spend = derive_nk_spend(&acc.nk, &addr.d_j);
        let nk_tag = derive_nk_tag(&nk_spend);
        let otag = owner_tag(&addr.auth_root, &addr.auth_pub_seed, &nk_tag);
        let rcm = derive_rcm(&rseed);
        let cm = commit(&addr.d_j, value, &ASSET_TEZ, &rcm, &otag);
        Note {
            nk_spend,
            nk_tag,
            auth_root: addr.auth_root,
            d_j: addr.d_j,
            v: value,
            rseed,
            cm,
            index,
            addr_index: j,
            asset_id: ASSET_TEZ,
        }
    }

    pub(super) fn payment_address_for_wallet_address(w: &WalletFile, j: u32) -> PaymentAddress {
        let (ek_v, _, ek_d, _) = w.kem_keys(j);
        w.addresses[j as usize].payment_address(&ek_v, &ek_d)
    }

    #[test]
    fn select_notes_rejects_when_more_than_five_inputs_needed() {
        let mut w = test_wallet(0);
        w.notes = (0..6)
            .map(|i| Note {
                nk_spend: ZERO,
                nk_tag: ZERO,
                auth_root: ZERO,
                d_j: ZERO,
                v: 10,
                rseed: ZERO,
                cm: u64_to_felt(i as u64 + 1),
                index: i,
                addr_index: 0,
                asset_id: ASSET_TEZ,
            })
            .collect();

        let five = w.select_notes(50).expect("5 notes of 10 should cover 50");
        assert_eq!(five.len(), 5);

        let err = w
            .select_notes(51)
            .expect_err("covering 51 with six notes of 10 requires 6 inputs and must fail");
        assert!(
            err.contains("caps inputs at 5"),
            "expected 'caps inputs at 5' in error, got: {err}"
        );
    }

    proptest! {
        #[test]
        fn prop_select_notes_returns_valid_covering_set(
            values in prop::collection::vec(1u64..10_000, 1..12)
        ) {
            let mut sorted = values.clone();
            sorted.sort_unstable_by(|a, b| b.cmp(a));
            let top5_total: u64 = sorted.iter().take(5).copied().sum();
            let amount = 1 + (top5_total / 2);
            let mut w = test_wallet(0);
            w.notes = values.iter().enumerate().map(|(i, v)| Note {
                nk_spend: ZERO,
                nk_tag: ZERO,
                auth_root: ZERO,
                d_j: ZERO,
                v: *v,
                rseed: ZERO,
                cm: u64_to_felt(i as u64 + 1),
                index: i,
                addr_index: 0,
                asset_id: ASSET_TEZ,
            }).collect();

            let selected = w.select_notes(amount).expect("selection should succeed");
            prop_assert!(selected.len() <= 5);
            let mut seen = std::collections::HashSet::new();
            let mut selected_sum: u128 = 0;
            for i in selected {
                prop_assert!(seen.insert(i));
                prop_assert!(i < w.notes.len());
                selected_sum += w.notes[i].v as u128;
            }

            prop_assert!(selected_sum >= amount as u128);
        }

        /// select_notes_of_asset returns ONLY notes of the
        /// requested asset. Even with a mixed-asset note bag, the
        /// picker must never include a wrong-asset note in the
        /// selection — that would break the per-asset balance the
        /// circuit enforces.
        #[test]
        fn prop_select_notes_of_asset_filters_by_asset(
            tez_values in prop::collection::vec(1u64..10_000, 0..6),
            fa2_values in prop::collection::vec(1u64..10_000, 1..6),
        ) {
            // Build a mixed note bag. fa2_values is non-empty so
            // we always have a primary-asset selection to make.
            let mut w = test_wallet(0);
            let primary_asset = hash(b"prop-fa2-asset");
            let mut idx = 0usize;
            for v in &tez_values {
                w.notes.push(Note {
                    nk_spend: ZERO,
                    nk_tag: ZERO,
                    auth_root: ZERO,
                    d_j: ZERO,
                    v: *v,
                    rseed: u64_to_felt(idx as u64),
                    cm: u64_to_felt(0xCC00 + idx as u64),
                    index: idx,
                    addr_index: 0,
                    asset_id: ASSET_TEZ,
                });
                idx += 1;
            }
            for v in &fa2_values {
                w.notes.push(Note {
                    nk_spend: ZERO,
                    nk_tag: ZERO,
                    auth_root: ZERO,
                    d_j: ZERO,
                    v: *v,
                    rseed: u64_to_felt(idx as u64),
                    cm: u64_to_felt(0xCC00 + idx as u64),
                    index: idx,
                    addr_index: 0,
                    asset_id: primary_asset,
                });
                idx += 1;
            }

            let fa2_total: u64 = fa2_values.iter().sum();
            let amount = fa2_total.min(1 + fa2_total / 2);
            let selected = w
                .select_notes_of_asset(&primary_asset, amount)
                .expect("selection should succeed");

            // Every selected note must carry the primary asset.
            for i in &selected {
                prop_assert_eq!(
                    w.notes[*i].asset_id,
                    primary_asset,
                    "selection MUST be filtered to the requested asset",
                );
            }
            // Selected sum must cover the amount.
            let sum: u128 = selected.iter().map(|&i| w.notes[i].v as u128).sum();
            prop_assert!(sum >= amount as u128);
        }

        /// balance_by_asset partitions the wallet's notes exactly:
        /// the sum of per-asset totals equals the unpartitioned
        /// balance. This is the "no notes silently disappear into
        /// the wrong asset" invariant.
        #[test]
        fn prop_balance_by_asset_sums_to_total(
            notes in prop::collection::vec(
                (any::<u64>(), prop::array::uniform32(any::<u8>())),
                0..20,
            ),
        ) {
            let mut w = test_wallet(0);
            for (i, (v, asset_bytes)) in notes.iter().enumerate() {
                w.notes.push(Note {
                    nk_spend: ZERO,
                    nk_tag: ZERO,
                    auth_root: ZERO,
                    d_j: ZERO,
                    v: *v,
                    rseed: u64_to_felt(i as u64),
                    cm: u64_to_felt(0xDD00 + i as u64),
                    index: i,
                    addr_index: 0,
                    asset_id: *asset_bytes,
                });
            }

            let by_asset_sum: u128 = w.balance_by_asset().iter().map(|(_, b)| *b).sum();
            prop_assert_eq!(by_asset_sum, w.balance());
        }

        /// balance_by_asset always reports tez (ASSET_TEZ) first
        /// when present. The wallet's display code relies on this
        /// ordering for the human-readable "Private balance: <n>"
        /// summary line.
        #[test]
        fn prop_balance_by_asset_orders_tez_first(
            asset_seed in any::<u32>(),
            n_tez in 0u32..5,
            n_fa2 in 0u32..5,
        ) {
            prop_assume!(n_tez > 0 || n_fa2 > 0);
            let mut w = test_wallet(0);
            let primary = hash(format!("asset-{}", asset_seed).as_bytes());
            prop_assume!(primary != ASSET_TEZ);
            let mut idx = 0usize;
            for _ in 0..n_tez {
                w.notes.push(Note {
                    nk_spend: ZERO, nk_tag: ZERO, auth_root: ZERO, d_j: ZERO,
                    v: 100, rseed: u64_to_felt(idx as u64), cm: u64_to_felt(0xEE00 + idx as u64),
                    index: idx, addr_index: 0, asset_id: ASSET_TEZ,
                });
                idx += 1;
            }
            for _ in 0..n_fa2 {
                w.notes.push(Note {
                    nk_spend: ZERO, nk_tag: ZERO, auth_root: ZERO, d_j: ZERO,
                    v: 200, rseed: u64_to_felt(idx as u64), cm: u64_to_felt(0xEE00 + idx as u64),
                    index: idx, addr_index: 0, asset_id: primary,
                });
                idx += 1;
            }

            let by_asset = w.balance_by_asset();
            if n_tez > 0 {
                prop_assert_eq!(by_asset[0].0, ASSET_TEZ);
            } else if n_fa2 > 0 {
                // No tez notes → tez doesn't appear at all.
                prop_assert!(by_asset.iter().all(|(a, _)| *a != ASSET_TEZ));
            }
        }
    }

    /// select_notes_of_asset must error cleanly when the wallet
    /// has no notes of the requested asset, regardless of how
    /// much tez it holds. This is the cross-asset-isolation
    /// invariant under failure.
    #[test]
    fn test_select_notes_of_asset_returns_error_for_unknown_asset() {
        let mut w = test_wallet(0);
        w.notes.push(Note {
            nk_spend: ZERO,
            nk_tag: ZERO,
            auth_root: ZERO,
            d_j: ZERO,
            v: 1_000_000,
            rseed: ZERO,
            cm: u64_to_felt(0xFFFF),
            index: 0,
            addr_index: 0,
            asset_id: ASSET_TEZ,
        });
        let unknown_asset = hash(b"never-deposited");
        let err = w
            .select_notes_of_asset(&unknown_asset, 100)
            .expect_err("must fail when no notes of asset exist");
        assert!(err.contains("insufficient"));
        // Tez balance is untouched.
        assert_eq!(w.balance(), 1_000_000);
        assert_eq!(w.available_balance(), 1_000_000);
    }

    /// A wallet with one note of an FA2 asset and zero tez can
    /// answer balance queries correctly for both assets — the
    /// nested-map structure of deposit_balances must report 0 for
    /// the missing inner key, not panic.
    #[test]
    fn test_balance_queries_handle_missing_inner_asset_correctly() {
        let mut w = test_wallet(0);
        let primary = hash(b"single-fa2");
        w.notes.push(Note {
            nk_spend: ZERO,
            nk_tag: ZERO,
            auth_root: ZERO,
            d_j: ZERO,
            v: 42,
            rseed: ZERO,
            cm: u64_to_felt(0xAAAA),
            index: 0,
            addr_index: 0,
            asset_id: primary,
        });
        assert_eq!(w.balance(), 42);
        let breakdown = w.balance_by_asset();
        assert_eq!(breakdown.len(), 1);
        assert_eq!(breakdown[0].0, primary);
        assert_eq!(breakdown[0].1, 42);
    }

    /// Mixed tez + FA2 wallet: balance_by_asset preserves both
    /// totals exactly, with tez first.
    #[test]
    fn test_mixed_wallet_balance_breakdown() {
        let mut w = test_wallet(0);
        let primary = hash(b"fa2-asset");
        w.notes.push(Note {
            nk_spend: ZERO,
            nk_tag: ZERO,
            auth_root: ZERO,
            d_j: ZERO,
            v: 100,
            rseed: ZERO,
            cm: u64_to_felt(1),
            index: 0,
            addr_index: 0,
            asset_id: ASSET_TEZ,
        });
        w.notes.push(Note {
            nk_spend: ZERO,
            nk_tag: ZERO,
            auth_root: ZERO,
            d_j: ZERO,
            v: 200,
            rseed: ZERO,
            cm: u64_to_felt(2),
            index: 1,
            addr_index: 0,
            asset_id: ASSET_TEZ,
        });
        w.notes.push(Note {
            nk_spend: ZERO,
            nk_tag: ZERO,
            auth_root: ZERO,
            d_j: ZERO,
            v: 500,
            rseed: ZERO,
            cm: u64_to_felt(3),
            index: 2,
            addr_index: 0,
            asset_id: primary,
        });
        let breakdown = w.balance_by_asset();
        assert_eq!(breakdown.len(), 2);
        assert_eq!(breakdown[0].0, ASSET_TEZ);
        assert_eq!(breakdown[0].1, 300);
        assert_eq!(breakdown[1].0, primary);
        assert_eq!(breakdown[1].1, 500);
    }

    #[test]
    fn test_auth_bds_advances_fixture_state_without_rebuild() {
        let mut w = test_wallet(1);
        let initial_root = w.addresses[0].auth_root;
        let initial_path = w.addresses[0].bds.current_path().to_vec();
        assert_eq!(initial_path.len(), AUTH_DEPTH);

        let first_idx = w.next_ots_key(0);
        assert_eq!(first_idx, 0);
        assert_eq!(w.ots_key_indices.get(&0), Some(&1));
        assert_eq!(w.addresses[0].auth_root, initial_root);
        let after_first = &w.addresses[0].bds;
        assert_eq!(after_first.next_index, 1);
        assert_eq!(after_first.current_path().len(), AUTH_DEPTH);
        assert_ne!(after_first.current_path(), initial_path.as_slice());

        let path_after_first = after_first.current_path().to_vec();
        let second_idx = w.next_ots_key(0);
        assert_eq!(second_idx, 1);
        assert_eq!(w.ots_key_indices.get(&0), Some(&2));
        assert_eq!(w.addresses[0].auth_root, initial_root);
        let after_second = &w.addresses[0].bds;
        assert_eq!(after_second.next_index, 2);
        assert_eq!(after_second.current_path().len(), AUTH_DEPTH);
        assert_ne!(after_second.current_path(), path_after_first.as_slice());
    }

    #[test]
    fn test_treehash_matches_small_reference_subtrees() {
        let mut master_sk = ZERO;
        master_sk[0] = 0x44;
        let acc = derive_account(&master_sk);
        let ask_j = derive_ask(&acc.ask_base, 0);
        let pub_seed = derive_auth_pub_seed(&ask_j);

        for (height, start_idx) in [(0u32, 5u32), (1, 6), (2, 8), (3, 16)] {
            let expected = small_subtree_root(&ask_j, &pub_seed, start_idx, height);
            let mut treehash = TreeHashState::new(height as usize);
            treehash.start(start_idx);
            while !treehash.finished {
                treehash.step(&ask_j, &pub_seed);
            }
            assert!(treehash.node.present, "treehash should produce a node");
            assert_eq!(
                treehash.node.value, expected,
                "treehash root mismatch at height {} start {}",
                height, start_idx
            );
            assert_eq!(treehash.node_start_idx, start_idx);
            assert_eq!(treehash.node_height, height as u8);
        }
    }

    #[test]
    fn test_export_detect_uses_detect_root_not_incoming_seed() {
        let w = test_wallet(0);
        let acc = w.account();
        let detect_root = derive_detect_root(&acc.incoming_seed);
        assert_ne!(
            detect_root, acc.incoming_seed,
            "detect export material must not expose incoming_seed"
        );
    }

    #[test]
    fn test_view_export_includes_address_metadata() {
        let w = test_wallet(2);
        let material = WatchKeyMaterial::from_view_wallet(&w);
        let WatchKeyMaterial::View {
            incoming_seed,
            addresses,
            ..
        } = material
        else {
            panic!("expected view material");
        };
        assert_eq!(incoming_seed, w.account().incoming_seed);
        assert_eq!(addresses.len(), 2);
        for (expected, exported) in w.addresses.iter().zip(addresses.iter()) {
            assert_eq!(exported.index, expected.index);
            assert_eq!(exported.d_j, expected.d_j);
            assert_eq!(exported.auth_root, expected.auth_root);
            assert_eq!(exported.auth_pub_seed, expected.auth_pub_seed);
            assert_eq!(exported.nk_tag, expected.nk_tag);
        }
    }

    #[test]
    fn test_detect_material_matches_wallet_note() {
        let w = test_wallet(1);
        let material = WatchKeyMaterial::from_detect_wallet(&w);
        let WatchKeyMaterial::Detect {
            detect_root,
            addr_count,
            ..
        } = material
        else {
            panic!("expected detect material");
        };
        let nm = note_memo_for_wallet_address(&w, 0, 55, felt_tag(b"watch-detect"), None);
        let detected = detect_record_for_note(&detect_root, addr_count, &nm)
            .expect("wallet note should match");
        assert_eq!(detected.addr_index, 0);
        assert_eq!(detected.index, nm.index);
        assert_eq!(detected.cm, nm.cm);
    }

    #[test]
    fn test_view_material_recovers_and_validates_note() {
        let w = test_wallet(1);
        let material = WatchKeyMaterial::from_view_wallet(&w);
        let WatchKeyMaterial::View {
            incoming_seed,
            addresses,
            ..
        } = material
        else {
            panic!("expected view material");
        };
        let nm =
            note_memo_for_wallet_address(&w, 0, 77, felt_tag(b"watch-view"), Some(b"watch-memo"));
        let recovered = view_record_for_note(&incoming_seed, &addresses, &nm)
            .expect("view material should recover wallet note");
        assert_eq!(recovered.addr_index, 0);
        assert_eq!(recovered.index, nm.index);
        assert_eq!(recovered.cm, nm.cm);
        assert_eq!(recovered.value, 77);
        assert_eq!(recovered.memo, b"watch-memo");
    }

    #[test]
    fn test_view_material_rejects_wrong_commitment() {
        let w = test_wallet(1);
        let material = WatchKeyMaterial::from_view_wallet(&w);
        let WatchKeyMaterial::View {
            incoming_seed,
            addresses,
            ..
        } = material
        else {
            panic!("expected view material");
        };
        let mut nm =
            note_memo_for_wallet_address(&w, 0, 77, felt_tag(b"watch-bad-cm"), Some(b"bad"));
        nm.cm[0] ^= 0x01;
        assert!(view_record_for_note(&incoming_seed, &addresses, &nm).is_none());
    }

    /// Phase E.5 regression for the view-watcher FA2-blindness bug.
    /// Before the fix, `view_record_for_note` hardcoded ASSET_TEZ
    /// when recomputing the commitment, so a view watcher silently
    /// dropped every FA2 receipt — the on-chain `cm` commits to the
    /// FA2 asset_id, not tez, so the comparison always failed. The
    /// fix iterates the candidate assets (tez + the zone's registered
    /// assets) and labels the recovered record with whichever matched.
    #[test]
    fn test_view_material_recovers_fa2_note_of_a_known_asset() {
        let fa2_asset = derive_asset_id("KT1Jg4fj5wwnKHuW8aa9uDX6dRYBdjXhm2sJ");
        assert_ne!(fa2_asset, ASSET_TEZ);
        set_known_assets(&[fa2_asset]);

        let w = test_wallet(1);
        let material = WatchKeyMaterial::from_view_wallet(&w);
        let WatchKeyMaterial::View {
            incoming_seed,
            addresses,
            ..
        } = material
        else {
            panic!("expected view material");
        };

        let nm = note_memo_for_wallet_address_with_asset(
            &w,
            0,
            123,
            felt_tag(b"watch-view-fa2"),
            Some(b"fa2-memo"),
            &fa2_asset,
        );
        let recovered = view_record_for_note(&incoming_seed, &addresses, &nm)
            .expect("view material must recover FA2 wallet notes");
        assert_eq!(recovered.addr_index, 0);
        assert_eq!(recovered.cm, nm.cm);
        assert_eq!(recovered.value, 123);
        assert_eq!(recovered.memo, b"fa2-memo");
        assert_eq!(
            recovered.asset_id, fa2_asset,
            "recovered record must be labelled with the FA2 asset_id, not tez",
        );
    }

    #[test]
    fn test_outgoing_export_and_watch_recover_sent_output() {
        let w = test_wallet(1);
        let material = WatchKeyMaterial::from_outgoing_wallet(&w);
        let WatchKeyMaterial::Outgoing { outgoing_seed, .. } = material else {
            panic!("expected outgoing material");
        };
        assert_eq!(outgoing_seed, w.account().outgoing_seed);
        assert_ne!(outgoing_seed, w.account().incoming_seed);

        let (ek_v, _, ek_d, _) = w.kem_keys(0);
        let address = w.addresses[0].payment_address(&ek_v, &ek_d);
        let note = build_output_note_with_outgoing(
            &address,
            91,
            Some(b"not in outgoing view"),
            &outgoing_seed,
            OutgoingNoteRole::TransferRecipient,
        )
        .expect("output note should build");
        let nm = NoteMemo {
            index: 7,
            cm: note.cm,
            enc: note.enc,
        };

        let recovered = outgoing_record_for_note(&outgoing_seed, &nm)
            .expect("outgoing material should recover sender note");
        assert_eq!(recovered.index, 7);
        assert_eq!(recovered.role, "transfer_recipient");
        assert_eq!(recovered.value, 91);
        assert_eq!(recovered.cm, nm.cm);
        assert_eq!(recovered.rseed, note.rseed);
        assert_eq!(recovered.d_j, address.d_j);
        assert_eq!(recovered.auth_root, address.auth_root);
        assert_eq!(recovered.auth_pub_seed, address.auth_pub_seed);
        assert_eq!(recovered.nk_tag, address.nk_tag);

        let other = test_wallet(1);
        assert!(
            outgoing_record_for_note(&other.account().incoming_seed, &nm).is_none(),
            "wrong key material must not recover outgoing note"
        );
    }

    /// Phase E.5 regression for the outgoing-watcher FA2-blindness
    /// bug. Before the fix, `OutgoingRecoveryPlaintext::commitment`
    /// hardcoded ASSET_TEZ, so an outgoing watcher (the sender's
    /// view of their own sent notes) silently dropped every FA2
    /// note they sent. The fix iterates the candidate registry and
    /// returns the asset that matches the on-chain `cm`. The
    /// OutgoingRecoveryPlaintext wire format is unchanged — we
    /// could not bump it without invalidating every existing
    /// outgoing-recovery ciphertext on chain.
    #[test]
    fn test_outgoing_material_recovers_fa2_note_of_a_known_asset() {
        let fa2_asset = derive_asset_id("KT1Jg4fj5wwnKHuW8aa9uDX6dRYBdjXhm2sJ");
        assert_ne!(fa2_asset, ASSET_TEZ);
        set_known_assets(&[fa2_asset]);

        let w = test_wallet(1);
        let outgoing_seed = w.account().outgoing_seed;
        let (ek_v, _, ek_d, _) = w.kem_keys(0);
        let address = w.addresses[0].payment_address(&ek_v, &ek_d);
        let note = build_output_note_with_outgoing_asset(
            &address,
            91,
            &fa2_asset,
            Some(b"fa2-outgoing"),
            &outgoing_seed,
            OutgoingNoteRole::TransferRecipient,
        )
        .expect("FA2 output note should build");
        let nm = NoteMemo {
            index: 11,
            cm: note.cm,
            enc: note.enc,
        };

        let recovered = outgoing_record_for_note(&outgoing_seed, &nm)
            .expect("outgoing material must recover FA2 sender note");
        assert_eq!(recovered.index, 11);
        assert_eq!(recovered.cm, nm.cm);
        assert_eq!(recovered.value, 91);
        assert_eq!(
            recovered.asset_id, fa2_asset,
            "recovered outgoing record must be labelled with the FA2 asset_id, not tez",
        );
    }

    #[test]
    fn test_outgoing_material_rejects_recovery_plaintext_with_wrong_commitment() {
        let w = test_wallet(1);
        let outgoing_seed = w.account().outgoing_seed;
        let (ek_v, _, ek_d, _) = w.kem_keys(0);
        let address = w.addresses[0].payment_address(&ek_v, &ek_d);
        let value = 91;
        let note = build_output_note_with_outgoing(
            &address,
            value,
            Some(b"not in outgoing view"),
            &outgoing_seed,
            OutgoingNoteRole::TransferRecipient,
        )
        .expect("output note should build");
        let mut nm = NoteMemo {
            index: 7,
            cm: note.cm,
            enc: note.enc,
        };

        let forged_recovery = outgoing_recovery_plaintext(
            &address,
            OutgoingNoteRole::TransferRecipient,
            value + 1,
            note.rseed,
        );
        nm.enc.outgoing_ct = encrypt_outgoing_recovery(&outgoing_seed, &nm.cm, &forged_recovery);
        assert!(
            decrypt_outgoing_recovery(&outgoing_seed, &nm.cm, &nm.enc.outgoing_ct).is_some(),
            "malformed sender recovery payload is still authenticated under the outgoing key"
        );

        assert!(
            outgoing_record_for_note(&outgoing_seed, &nm).is_none(),
            "outgoing watch must not trust metadata that does not recompute to the note commitment"
        );

        let feed = NotesFeedResp {
            notes: vec![nm],
            next_cursor: 8,
        };
        let mut watch = WatchWalletFile::from_material(WatchKeyMaterial::from_outgoing_wallet(&w));
        let summary = apply_watch_feed(&mut watch, &feed);
        assert_eq!(summary.found, 0);
        assert_eq!(watch.status().outgoing_total, 0);
    }

    #[test]
    fn test_apply_watch_feed_outgoing_tracks_sender_outputs() {
        let w = test_wallet(1);
        let outgoing_seed = w.account().outgoing_seed;
        let (ek_v, _, ek_d, _) = w.kem_keys(0);
        let address = w.addresses[0].payment_address(&ek_v, &ek_d);
        let note = build_output_note_with_outgoing(
            &address,
            12,
            None,
            &outgoing_seed,
            OutgoingNoteRole::ProducerFee,
        )
        .expect("output note should build");
        let feed = NotesFeedResp {
            notes: vec![NoteMemo {
                index: 3,
                cm: note.cm,
                enc: note.enc,
            }],
            next_cursor: 4,
        };
        let mut watch = WatchWalletFile::from_material(WatchKeyMaterial::from_outgoing_wallet(&w));

        let summary = apply_watch_feed(&mut watch, &feed);

        assert_eq!(summary.found, 1);
        assert_eq!(summary.next_cursor, 4);
        let status = watch.status();
        assert_eq!(status.mode, "outgoing");
        assert_eq!(status.tracked, 1);
        assert_eq!(status.outgoing_total, 12);
        assert_eq!(status.outgoing_notes[0].role, "producer_fee");
    }

    proptest! {
        #[test]
        fn prop_view_material_recovers_wallet_notes(
            value in 1u64..1_000_000u64,
            memo in prop::collection::vec(any::<u8>(), 0..32),
            mut rseed in any::<[u8; 32]>(),
        ) {
            rseed[31] &= 0x07;
            let w = test_wallet(1);
            let material = WatchKeyMaterial::from_view_wallet(&w);
            let WatchKeyMaterial::View {
                incoming_seed,
                addresses,
                ..
            } = material else {
                panic!("expected view material");
            };
            let memo_opt = if memo.is_empty() {
                None
            } else {
                Some(memo.as_slice())
            };
            let expected_memo = if memo.is_empty() {
                vec![0xF6]
            } else {
                trim_decrypted_memo(memo.clone())
            };
            let nm = note_memo_for_wallet_address(&w, 0, value, rseed, memo_opt);
            let recovered = view_record_for_note(&incoming_seed, &addresses, &nm)
                .expect("wallet note should recover with viewing material");
            prop_assert_eq!(recovered.addr_index, 0);
            prop_assert_eq!(recovered.value, value);
            prop_assert_eq!(recovered.cm, nm.cm);
            prop_assert_eq!(recovered.memo, expected_memo);
        }

        #[test]
        fn prop_view_status_sums_values_without_leaking_secrets(
            values in prop::collection::vec(0u16..10_000u16, 0..12),
        ) {
            let notes: Vec<ViewedNoteRecord> = values
                .iter()
                .enumerate()
                .map(|(idx, value)| {
                    let mut cm = ZERO;
                    cm[..8].copy_from_slice(&(idx as u64).to_le_bytes());
                    ViewedNoteRecord {
                        index: idx,
                        addr_index: (idx % 3) as u32,
                        cm,
                        value: *value as u64,
                        memo: vec![idx as u8],
                        asset_id: ASSET_TEZ,
                    }
                })
                .collect();
            let watch = WatchWalletFile::View {
                version: WATCH_WALLET_VERSION,
                incoming_seed: felt_tag(b"watch-status-seed"),
                addresses: Vec::new(),
                scanned: values.len(),
                notes,
            };

            let status = watch.status();
            let status_json = serde_json::to_string(&status).expect("serialize watch status");
            prop_assert_eq!(status.mode, "view");
            prop_assert_eq!(status.tracked, values.len());
            prop_assert_eq!(
                status.incoming_total,
                values.iter().map(|value| *value as u128).sum::<u128>()
            );
            prop_assert!(!status_json.contains("incoming_seed"));
            prop_assert!(!status_json.contains("detect_root"));
        }
    }

    #[test]
    fn test_apply_watch_feed_detect_deduplicates_and_advances_cursor() {
        let w = test_wallet(1);
        let mut state = WatchWalletFile::from_material(WatchKeyMaterial::from_detect_wallet(&w));
        let note = note_memo_for_wallet_address(&w, 0, 12, felt_tag(b"watch-detect-feed"), None);
        let feed = NotesFeedResp {
            notes: vec![note.clone(), note],
            next_cursor: 9,
        };

        let first = apply_watch_feed(&mut state, &feed);
        assert_eq!(first.found, 1);
        assert_eq!(first.next_cursor, 9);
        let status = state.status();
        assert_eq!(status.scanned, 9);
        assert_eq!(status.tracked, 1);

        let second = apply_watch_feed(&mut state, &feed);
        assert_eq!(second.found, 0);
        assert_eq!(state.status().tracked, 1);
    }

    #[test]
    fn test_apply_watch_feed_view_tracks_incoming_total() {
        let w = test_wallet(1);
        let mut state = WatchWalletFile::from_material(WatchKeyMaterial::from_view_wallet(&w));
        let note_1 = note_memo_for_wallet_address(&w, 0, 12, felt_tag(b"watch-view-1"), None);
        let note_2 =
            note_memo_for_wallet_address(&w, 0, 18, felt_tag(b"watch-view-2"), Some(b"memo"));
        let mut alien =
            note_memo_for_wallet_address(&w, 0, 99, felt_tag(b"watch-view-alien"), None);
        alien.cm[0] ^= 0x01;
        let feed = NotesFeedResp {
            notes: vec![note_1, alien, note_2],
            next_cursor: 7,
        };

        let summary = apply_watch_feed(&mut state, &feed);
        assert_eq!(summary.found, 2);
        let status = state.status();
        assert_eq!(status.mode, "view");
        assert_eq!(status.scanned, 7);
        assert_eq!(status.tracked, 2);
        assert_eq!(status.incoming_total, 30);
        assert_eq!(status.notes.len(), 2);
        assert_eq!(status.notes[1].memo, b"memo");
    }

    #[test]
    fn test_apply_watch_feed_view_is_idempotent() {
        let w = test_wallet(1);
        let mut state = WatchWalletFile::from_material(WatchKeyMaterial::from_view_wallet(&w));
        let note =
            note_memo_for_wallet_address(&w, 0, 27, felt_tag(b"watch-view-repeat"), Some(b"dup"));
        let feed = NotesFeedResp {
            notes: vec![note.clone(), note],
            next_cursor: 11,
        };

        let first = apply_watch_feed(&mut state, &feed);
        let second = apply_watch_feed(&mut state, &feed);
        let status = state.status();

        assert_eq!(first.found, 1);
        assert_eq!(second.found, 0);
        assert_eq!(status.mode, "view");
        assert_eq!(status.scanned, 11);
        assert_eq!(status.tracked, 1);
        assert_eq!(status.incoming_total, 27);
        assert_eq!(status.notes[0].memo, b"dup");
    }

    #[test]
    fn test_watch_init_from_view_export_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let watch_path = dir.path().join("watch.json");
        let material_path = dir.path().join("watch.view.json");
        let wallet_path_str = wallet_path.to_str().unwrap();
        let watch_path_str = watch_path.to_str().unwrap();
        let material_path_str = material_path.to_str().unwrap();

        let w = test_wallet(2);
        save_wallet(wallet_path_str, &w).expect("save wallet");
        cmd_export_view(wallet_path_str, Some(material_path_str)).expect("export view");
        cmd_watch_init(watch_path_str, material_path_str, false).expect("init watch wallet");

        let watch = load_watch_wallet(watch_path_str).expect("load watch wallet");
        match watch {
            WatchWalletFile::View {
                version,
                incoming_seed,
                addresses,
                scanned,
                notes,
            } => {
                assert_eq!(version, WATCH_WALLET_VERSION);
                assert_eq!(incoming_seed, w.account().incoming_seed);
                assert_eq!(addresses.len(), 2);
                assert_eq!(scanned, 0);
                assert!(notes.is_empty());
            }
            WatchWalletFile::Detect { .. } | WatchWalletFile::Outgoing { .. } => {
                panic!("expected view watch wallet")
            }
        }
    }

    #[test]
    fn test_watch_init_from_detect_export_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let watch_path = dir.path().join("watch.json");
        let material_path = dir.path().join("watch.detect.json");
        let wallet_path_str = wallet_path.to_str().unwrap();
        let watch_path_str = watch_path.to_str().unwrap();
        let material_path_str = material_path.to_str().unwrap();

        let w = test_wallet(3);
        save_wallet(wallet_path_str, &w).expect("save wallet");
        cmd_export_detect(wallet_path_str, Some(material_path_str)).expect("export detect");
        cmd_watch_init(watch_path_str, material_path_str, false).expect("init watch wallet");

        let watch = load_watch_wallet(watch_path_str).expect("load watch wallet");
        match watch {
            WatchWalletFile::Detect {
                version,
                detect_root,
                addr_count,
                scanned,
                matches,
            } => {
                assert_eq!(version, WATCH_WALLET_VERSION);
                assert_eq!(detect_root, derive_detect_root(&w.account().incoming_seed));
                assert_eq!(addr_count, 3);
                assert_eq!(scanned, 0);
                assert!(matches.is_empty());
            }
            WatchWalletFile::View { .. } | WatchWalletFile::Outgoing { .. } => {
                panic!("expected detect watch wallet")
            }
        }
    }

    #[test]
    fn test_watch_init_force_overwrites_existing_wallet_mode() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let watch_path = dir.path().join("watch.json");
        let view_path = dir.path().join("watch.view.json");
        let detect_path = dir.path().join("watch.detect.json");
        let wallet_path_str = wallet_path.to_str().unwrap();
        let watch_path_str = watch_path.to_str().unwrap();
        let view_path_str = view_path.to_str().unwrap();
        let detect_path_str = detect_path.to_str().unwrap();

        let w = test_wallet(2);
        save_wallet(wallet_path_str, &w).expect("save wallet");
        cmd_export_view(wallet_path_str, Some(view_path_str)).expect("export view");
        cmd_export_detect(wallet_path_str, Some(detect_path_str)).expect("export detect");
        cmd_watch_init(watch_path_str, view_path_str, false).expect("init view watch");

        let err = cmd_watch_init(watch_path_str, detect_path_str, false)
            .expect_err("re-init without force should fail");
        assert!(err.contains("already exists"));

        cmd_watch_init(watch_path_str, detect_path_str, true).expect("force overwrite watch");
        match load_watch_wallet(watch_path_str).expect("load overwritten watch") {
            WatchWalletFile::Detect { addr_count, .. } => assert_eq!(addr_count, 2),
            WatchWalletFile::View { .. } | WatchWalletFile::Outgoing { .. } => {
                panic!("expected detect watch wallet after overwrite")
            }
        }
    }

    #[test]
    fn test_run_detection_service_once_view_mode_syncs_and_sanitizes_status() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let watch_path = dir.path().join("watch.json");
        let material_path = dir.path().join("watch.view.json");
        let wallet_path_str = wallet_path.to_str().unwrap();
        let watch_path_str = watch_path.to_str().unwrap();
        let material_path_str = material_path.to_str().unwrap();

        let w = test_wallet(1);
        let note =
            note_memo_for_wallet_address(&w, 0, 91, felt_tag(b"watch-service-view"), Some(b"hi"));

        save_wallet(wallet_path_str, &w).expect("save wallet");
        cmd_export_view(wallet_path_str, Some(material_path_str)).expect("export view");
        cmd_watch_init(watch_path_str, material_path_str, false).expect("init watch wallet");

        let mut zone = MockZone::default();
        zone.push_note(&note);
        let base_url = spawn_mock_zone(zone);
        let profile = zone_profile_for_url(&base_url);
        let profile_path = default_network_profile_path(watch_path_str);
        save_network_profile(&profile_path, &profile).expect("save profile");

        let (status, summary) =
            run_detection_service_once(watch_path_str).expect("detection service sync");
        assert_eq!(summary.found, 1);
        assert_eq!(summary.next_cursor, 1);
        assert_eq!(status.mode, "view");
        assert_eq!(status.tracked, 1);
        assert_eq!(status.incoming_total, 91);
        assert_eq!(status.notes.len(), 1);
        assert_eq!(status.notes[0].memo, b"hi");

        let status_json = serde_json::to_string(&status).expect("serialize status");
        assert!(!status_json.contains("incoming_seed"));
        assert!(!status_json.contains("detect_root"));
    }

    #[test]
    fn test_run_detection_service_once_detect_mode_syncs_candidates() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let watch_path = dir.path().join("watch.json");
        let material_path = dir.path().join("watch.detect.json");
        let wallet_path_str = wallet_path.to_str().unwrap();
        let watch_path_str = watch_path.to_str().unwrap();
        let material_path_str = material_path.to_str().unwrap();

        let w = test_wallet(1);
        let note = note_memo_for_wallet_address(&w, 0, 73, felt_tag(b"watch-service-detect"), None);

        save_wallet(wallet_path_str, &w).expect("save wallet");
        cmd_export_detect(wallet_path_str, Some(material_path_str)).expect("export detect");
        cmd_watch_init(watch_path_str, material_path_str, false).expect("init watch wallet");

        let mut zone = MockZone::default();
        zone.push_note(&note);
        let base_url = spawn_mock_zone(zone);
        let profile = zone_profile_for_url(&base_url);
        let profile_path = default_network_profile_path(watch_path_str);
        save_network_profile(&profile_path, &profile).expect("save profile");

        let (status, summary) =
            run_detection_service_once(watch_path_str).expect("detection service sync");
        assert_eq!(summary.found, 1);
        assert_eq!(status.mode, "detect");
        assert_eq!(status.incoming_total, 0);
        assert_eq!(status.spend_status, "candidate_matches_only");
        assert_eq!(status.matches.len(), 1);
        assert_eq!(status.matches[0].cm, note.cm);
    }

    #[test]
    fn test_load_detection_service_status_is_sanitized() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let watch_path = dir.path().join("watch.json");
        let material_path = dir.path().join("watch.view.json");
        let wallet_path_str = wallet_path.to_str().unwrap();
        let watch_path_str = watch_path.to_str().unwrap();
        let material_path_str = material_path.to_str().unwrap();

        let w = test_wallet(1);
        save_wallet(wallet_path_str, &w).expect("save wallet");
        cmd_export_view(wallet_path_str, Some(material_path_str)).expect("export view");
        cmd_watch_init(watch_path_str, material_path_str, false).expect("init watch wallet");

        let status = load_detection_service_status(watch_path_str).expect("load service status");
        let status_json = serde_json::to_string(&status).expect("serialize status");
        assert_eq!(status.mode, "view");
        assert_eq!(status.tracked, 0);
        assert_eq!(status.incoming_total, 0);
        assert!(!status_json.contains("incoming_seed"));
        assert!(!status_json.contains("detect_root"));
        assert!(!status_json.contains("auth_root"));
    }

    #[test]
    fn test_validate_detection_service_wallet_rejects_private_wallet_file() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();

        save_wallet(wallet_path_str, &test_wallet(1)).expect("save private wallet");
        let err = validate_detection_service_wallet(wallet_path_str)
            .expect_err("private spending wallet must not validate as watch wallet");
        assert!(err.contains("parse watch wallet"));
    }

    #[test]
    fn test_per_address_kem_keys_are_deterministic_and_distinct() {
        let w = test_wallet(0);
        let (ek_v0_a, dk_v0_a, ek_d0_a, dk_d0_a) = w.kem_keys(0);
        let (ek_v0_b, dk_v0_b, ek_d0_b, dk_d0_b) = w.kem_keys(0);
        let (ek_v1, dk_v1, ek_d1, dk_d1) = w.kem_keys(1);

        assert_eq!(ek_v0_a.to_bytes(), ek_v0_b.to_bytes());
        assert_eq!(dk_v0_a.to_bytes(), dk_v0_b.to_bytes());
        assert_eq!(ek_d0_a.to_bytes(), ek_d0_b.to_bytes());
        assert_eq!(dk_d0_a.to_bytes(), dk_d0_b.to_bytes());
        assert_ne!(ek_v0_a.to_bytes(), ek_v1.to_bytes());
        assert_ne!(dk_v0_a.to_bytes(), dk_v1.to_bytes());
        assert_ne!(ek_d0_a.to_bytes(), ek_d1.to_bytes());
        assert_ne!(dk_d0_a.to_bytes(), dk_d1.to_bytes());
    }

    #[test]
    fn test_try_recover_note_new_per_address_wallet() {
        let w = test_wallet(1);
        let acc = w.account();
        let addr = &w.addresses[0];
        let nk_sp = derive_nk_spend(&acc.nk, &addr.d_j);
        let nk_tg = derive_nk_tag(&nk_sp);
        let otag = owner_tag(&addr.auth_root, &addr.auth_pub_seed, &nk_tg);
        let rseed = random_felt();
        let rcm = derive_rcm(&rseed);
        let cm = commit(&addr.d_j, 77, &ASSET_TEZ, &rcm, &otag);
        let (ek_v, _, ek_d, _) = w.kem_keys(0);
        let enc = encrypt_note(77, &rseed, Some(b"new"), &ek_v, &ek_d);
        let nm = NoteMemo { index: 5, cm, enc };

        let note = w
            .try_recover_note(&nm)
            .expect("new per-address note should recover");
        assert_eq!(note.index, 5);
        assert_eq!(note.addr_index, 0);
        assert_eq!(note.v, 77);
        assert_eq!(note.cm, cm);
    }

    #[test]
    fn test_try_recover_note_rejects_phantom_note_with_wrong_commitment() {
        let w = test_wallet(1);
        let mut rseed = ZERO;
        rseed[0] = 0x55;
        let mut nm = note_memo_for_wallet_address(&w, 0, 77, rseed, Some(b"phantom"));
        nm.cm[0] ^= 0x01;
        assert!(
            w.try_recover_note(&nm).is_none(),
            "wallet must reject decrypted notes whose commitment does not match"
        );
    }

    #[test]
    fn test_try_recover_note_rejects_wrong_owner_metadata_even_with_valid_decryption() {
        let w = test_wallet(1);
        let d_j = w.addresses[0].d_j;
        let (ek_v, _, ek_d, _) = w.kem_keys(0);
        let mut other_master_sk = ZERO;
        other_master_sk[0] = 0x91;
        let other_acc = derive_account(&other_master_sk);
        let other_d = derive_address(&other_acc.incoming_seed, 0);
        let other_ask = derive_ask(&other_acc.ask_base, 0);
        let other_auth_pub_seed = derive_auth_pub_seed(&other_ask);
        let other_auth_root = hash_two(&felt_tag(b"wrong-otag"), &other_auth_pub_seed);
        let other_nk_sp = derive_nk_spend(&other_acc.nk, &other_d);
        let other_nk_tag = derive_nk_tag(&other_nk_sp);
        let other_owner_tag = owner_tag(&other_auth_root, &other_auth_pub_seed, &other_nk_tag);
        let mut rseed = ZERO;
        rseed[0] = 0x22;
        let cm = commit(&d_j, 88, &ASSET_TEZ, &derive_rcm(&rseed), &other_owner_tag);
        let nm = NoteMemo {
            index: 3,
            cm,
            enc: encrypt_note(88, &rseed, Some(b"wrong-owner"), &ek_v, &ek_d),
        };

        assert!(
            w.try_recover_note(&nm).is_none(),
            "wallet must recompute owner metadata and reject non-spendable notes"
        );
    }

    #[test]
    fn test_save_wallet_roundtrip_cleans_tmp_file() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();
        let w = test_wallet(1);

        save_wallet(wallet_path_str, &w).expect("wallet should save");
        let loaded = load_wallet(wallet_path_str).expect("wallet should load");

        assert_eq!(loaded.addr_counter, 1);
        assert_eq!(loaded.master_sk, w.master_sk);
        assert!(!dir.path().join("wallet.json.tmp").exists());
    }

    #[test]
    fn test_save_wallet_writes_auth_floor_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();
        let w = test_wallet(1);

        save_wallet(wallet_path_str, &w).expect("wallet should save");

        let floor_path = wallet_auth_floor_path(wallet_path_str);
        let floor: WalletAuthFloor =
            serde_json::from_str(&std::fs::read_to_string(&floor_path).expect("read floor"))
                .expect("parse floor");

        assert_eq!(floor.wallet_fingerprint, hash(&w.master_sk));
        assert_eq!(floor.addr_counter, w.addr_counter);
        assert_eq!(
            floor.ots_key_indices.get(&0),
            Some(&w.addresses[0].bds.next_index)
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_save_wallet_sets_private_file_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let w = test_wallet(1);

        save_wallet(wallet_path.to_str().unwrap(), &w).expect("wallet should save");

        let mode = std::fs::metadata(&wallet_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn test_private_temp_files_start_with_private_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let (tmp_path, _file) =
            create_private_temp_file(&wallet_path, "wallet").expect("create private temp file");

        let mode = std::fs::metadata(&tmp_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn test_load_wallet_rejects_invalid_json() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        std::fs::write(&wallet_path, "{not-json").expect("write invalid wallet");

        let err = match load_wallet(wallet_path.to_str().unwrap()) {
            Ok(_) => panic!("invalid wallet must fail"),
            Err(err) => err,
        };
        assert!(err.contains("parse wallet"));
    }

    #[test]
    fn test_load_wallet_reports_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("missing-wallet.json");
        let err = match load_wallet(wallet_path.to_str().unwrap()) {
            Ok(_) => panic!("missing wallet must fail"),
            Err(err) => err,
        };
        assert!(err.contains("read wallet"));
    }

    #[test]
    fn test_load_wallet_rejects_stale_backup_against_auth_floor() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();
        let backup_path = dir.path().join("wallet-backup.json");

        let original = test_wallet(1);
        save_wallet(wallet_path_str, &original).expect("save original wallet");
        std::fs::copy(&wallet_path, &backup_path).expect("copy backup");

        let mut advanced = load_wallet(wallet_path_str).expect("reload wallet");
        let _ = advanced
            .reserve_next_auth(0)
            .expect("fixture wallet should advance auth state");
        save_wallet(wallet_path_str, &advanced).expect("save advanced wallet");

        std::fs::copy(&backup_path, &wallet_path).expect("restore stale wallet file");
        let err = match load_wallet(wallet_path_str) {
            Ok(_) => panic!("stale restore should be rejected"),
            Err(err) => err,
        };
        assert!(err.contains("stale backup"), "unexpected error: {}", err);
    }

    #[test]
    fn test_load_wallet_rejects_stale_bds_state_behind_recorded_key_index() {
        // A partially restored wallet whose ots_key_indices was carried forward
        // (so it matches the floor) while the address's BDS state is stale: the
        // signer would reuse the stale key, so the load must fail.
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();

        let original = test_wallet(1);
        save_wallet(wallet_path_str, &original).expect("save original wallet");
        let stale_json = std::fs::read_to_string(&wallet_path).unwrap();

        let mut advanced = load_wallet(wallet_path_str).expect("reload wallet");
        let _ = advanced.reserve_next_auth(0).expect("advance auth state");
        let advanced_next = advanced.addresses[0].bds.next_index;
        save_wallet(wallet_path_str, &advanced).expect("save advanced wallet");

        let mut tampered: serde_json::Value = serde_json::from_str(&stale_json).unwrap();
        tampered["ots_key_indices"] = serde_json::json!({ "0": advanced_next });
        std::fs::write(&wallet_path, serde_json::to_string(&tampered).unwrap()).unwrap();

        let err = match load_wallet(wallet_path_str) {
            Ok(_) => panic!("stale BDS state must be rejected"),
            Err(err) => err,
        };
        assert!(err.contains("stale backup"), "unexpected error: {}", err);

        // Without the floor sidecar, the mismatch itself is still refused.
        std::fs::remove_file(wallet_auth_floor_path(wallet_path_str)).unwrap();
        let err = match load_wallet(wallet_path_str) {
            Ok(_) => panic!("inconsistent key index must be rejected"),
            Err(err) => err,
        };
        assert!(
            err.contains("wallet is inconsistent"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_load_wallet_refuses_a_signed_wallet_without_its_floor() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();

        // A wallet that never signed has nothing to roll back.
        save_wallet(wallet_path_str, &test_wallet(1)).expect("save wallet");
        std::fs::remove_file(wallet_auth_floor_path(wallet_path_str)).unwrap();
        let mut wallet = load_wallet(wallet_path_str).expect("unsigned wallet loads");

        let _ = wallet.reserve_next_auth(0).expect("advance auth state");
        save_wallet(wallet_path_str, &wallet).expect("save signed wallet");
        std::fs::remove_file(wallet_auth_floor_path(wallet_path_str)).unwrap();
        let err = match load_wallet(wallet_path_str) {
            Ok(_) => panic!("a signed wallet without its floor must be refused"),
            Err(err) => err,
        };
        assert!(
            err.contains(ACCEPT_MISSING_LMS_FLOOR_ENV),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_load_wallet_ignores_another_wallets_floor() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();
        let other_path = dir.path().join("other.json");
        let other_path_str = other_path.to_str().unwrap();

        let mut wallet = test_wallet(1);
        let _ = wallet.reserve_next_auth(0).expect("advance auth state");
        save_wallet(wallet_path_str, &wallet).expect("save wallet");

        // Another wallet's floor in this wallet's place checks nothing.
        let mut other = test_wallet(1);
        other.master_sk = [0x77; 32];
        save_wallet(other_path_str, &other).expect("save other wallet");
        std::fs::rename(
            wallet_auth_floor_path(other_path_str),
            wallet_auth_floor_path(wallet_path_str),
        )
        .unwrap();
        let err = match load_wallet(wallet_path_str) {
            Ok(_) => panic!("a floor of another wallet must not count"),
            Err(err) => err,
        };
        assert!(
            err.contains(ACCEPT_MISSING_LMS_FLOOR_ENV),
            "unexpected error: {}",
            err
        );

        // An unreadable floor is an error, not a missing one.
        std::fs::remove_file(wallet_auth_floor_path(wallet_path_str)).unwrap();
        std::fs::create_dir(wallet_auth_floor_path(wallet_path_str)).unwrap();
        let err = match load_wallet(wallet_path_str) {
            Ok(_) => panic!("an unreadable floor must be refused"),
            Err(err) => err,
        };
        assert!(err.contains("read auth floor"), "unexpected error: {}", err);
    }

    #[cfg(unix)]
    #[test]
    fn test_wallet_sidecars_follow_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let link_path = dir.path().join("link.json");
        save_wallet(wallet_path.to_str().unwrap(), &test_wallet(1)).expect("save wallet");
        std::os::unix::fs::symlink(&wallet_path, &link_path).unwrap();

        assert_eq!(
            wallet_auth_floor_path(link_path.to_str().unwrap()),
            wallet_auth_floor_path(wallet_path.to_str().unwrap())
        );
        {
            let _guard = acquire_wallet_lock(wallet_path.to_str().unwrap()).expect("lock");
            let err = acquire_wallet_lock(link_path.to_str().unwrap()).unwrap_err();
            assert!(
                err.contains("wallet is locked by another process"),
                "unexpected error: {}",
                err
            );
        }

        // Saving through the link writes the wallet it points to and keeps
        // the link: replacing it would split one wallet into two.
        let mut wallet = load_wallet(link_path.to_str().unwrap()).expect("load via link");
        let _ = wallet.reserve_next_auth(0).expect("advance auth state");
        save_wallet(link_path.to_str().unwrap(), &wallet).expect("save via link");
        assert!(std::fs::symlink_metadata(&link_path)
            .unwrap()
            .file_type()
            .is_symlink());
        let through_real = load_wallet(wallet_path.to_str().unwrap()).expect("load real");
        assert_eq!(
            through_real.addresses[0].bds.next_index,
            wallet.addresses[0].bds.next_index
        );
        assert!(!dir.path().join("link.json.xmss-floor").exists());

        // Before the wallet exists, its directory is resolved instead.
        let fresh = dir.path().join("sub").join("..").join("fresh.json");
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        assert_eq!(
            wallet_lock_path(fresh.to_str().unwrap()),
            std::fs::canonicalize(dir.path())
                .unwrap()
                .join("fresh.json.lock")
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_stale_witness_files_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        let old = std::time::SystemTime::now() - 2 * STALE_WITNESS_AGE;
        let make = |name: &str, age: std::time::SystemTime| {
            let path = dir.path().join(name);
            let file = std::fs::File::create(&path).unwrap();
            file.set_modified(age).unwrap();
            (path, file)
        };
        let (dead, _) = make(&format!("{}dead", WITNESS_TEMP_PREFIX), old);
        let (live, live_file) = make(&format!("{}live", WITNESS_TEMP_PREFIX), old);
        live_file.try_lock().unwrap();
        let (fresh, _) = make(
            &format!("{}fresh", WITNESS_TEMP_PREFIX),
            std::time::SystemTime::now(),
        );
        let (other, _) = make("unrelated", old);
        remove_stale_witness_files(dir.path());
        assert!(!dead.exists());
        assert!(live.exists(), "a locked witness file is in use");
        assert!(fresh.exists(), "a new file may not be locked yet");
        assert!(other.exists());
        drop(live_file);
    }

    #[test]
    fn test_load_address_rejects_invalid_json() {
        let dir = tempfile::tempdir().unwrap();
        let address_path = dir.path().join("address.json");
        std::fs::write(&address_path, "{\"d_j\": 1").expect("write invalid address");

        let err =
            load_address(address_path.to_str().unwrap()).expect_err("invalid address must fail");
        assert!(err.contains("parse address"));
    }

    #[test]
    fn test_load_address_reports_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let address_path = dir.path().join("missing-address.json");
        let err =
            load_address(address_path.to_str().unwrap()).expect_err("missing address must fail");
        assert!(err.contains("read address"));
    }

    #[test]
    fn test_wallet_lock_rejects_concurrent_access() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();

        let _guard = acquire_wallet_lock(wallet_path_str).expect("first lock should succeed");
        let err = acquire_wallet_lock(wallet_path_str).unwrap_err();
        assert!(
            err.contains("wallet is locked by another process"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_wallet_lock_ignores_leftover_lock_file() {
        // A lock file left by a crashed process (old PID-file format or not)
        // holds no flock, so it never blocks the next holder.
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();
        let lock_path = wallet_lock_path(wallet_path_str);

        for leftover in ["999999\n", "not-a-pid\n", ""] {
            std::fs::write(&lock_path, leftover).expect("write leftover lock");
            let guard =
                acquire_wallet_lock(wallet_path_str).expect("leftover lock file must not block");
            assert_eq!(
                std::fs::read_to_string(&lock_path).unwrap(),
                format!("{}\n", std::process::id())
            );
            drop(guard);
        }
    }

    #[test]
    fn test_wallet_lock_is_released_on_drop_and_reacquirable() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();

        let guard = acquire_wallet_lock(wallet_path_str).expect("first lock");
        drop(guard);
        let _guard = acquire_wallet_lock(wallet_path_str).expect("lock must be free after drop");
        assert!(acquire_wallet_lock(wallet_path_str).is_err());
    }

    #[test]
    fn test_wallet_lock_admits_one_holder_under_contention() {
        // Many threads race for the lock, each through its own open file
        // description: exactly one may hold it at any time.
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap().to_string();
        let holders = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let max_holders = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let path = wallet_path_str.clone();
                let holders = holders.clone();
                let max_holders = max_holders.clone();
                std::thread::spawn(move || {
                    for _ in 0..200 {
                        if let Ok(guard) = acquire_wallet_lock(&path) {
                            let now = holders.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                            max_holders.fetch_max(now, std::sync::atomic::Ordering::SeqCst);
                            std::thread::yield_now();
                            holders.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                            drop(guard);
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(max_holders.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn test_ensure_path_matches_root_rejects_mismatch() {
        let expected = [1u8; 32];
        let actual = [2u8; 32];
        let err = ensure_path_matches_root(&actual, &expected, 7).unwrap_err();
        assert!(err.contains("stale Merkle path"));
        assert!(err.contains("tree index 7"));
    }

    #[test]
    fn test_next_address_derivation_is_isolated_per_index() {
        let w = test_wallet(3);
        let state0 = w.addresses[0].clone();
        let (ek_v0, _, ek_d0, _) = w.kem_keys(state0.index);
        let state1 = w.addresses[1].clone();
        let (ek_v1, _, ek_d1, _) = w.kem_keys(state1.index);

        assert_ne!(state0.index, state1.index);
        assert_ne!(state0.d_j, state1.d_j);
        assert_ne!(state0.auth_root, state1.auth_root);
        assert_ne!(state0.nk_tag, state1.nk_tag);
        assert_ne!(ek_v0.to_bytes(), ek_v1.to_bytes());
        assert_ne!(ek_d0.to_bytes(), ek_d1.to_bytes());
    }

    #[test]
    fn test_next_address_reuses_preseeded_fixture_without_derivation() {
        let base = base_test_wallet();
        let mut wallet = WalletFile {
            master_sk: base.master_sk,
            addresses: base.addresses[..2].to_vec(),
            addr_counter: 0,
            notes: vec![],
            scanned: 0,
            ots_key_indices: std::collections::HashMap::new(),
            pending_spends: vec![],
            pending_deposits: vec![],
            deposit_nonce: 0,
        };

        let (state0, addr0) = wallet.next_address().expect("first fixture address");
        let (state1, addr1) = wallet.next_address().expect("second fixture address");

        assert_eq!(state0.index, 0);
        assert_eq!(state1.index, 1);
        assert_eq!(addr0.auth_root, base.addresses[0].auth_root);
        assert_eq!(addr1.auth_root, base.addresses[1].auth_root);
        assert_eq!(wallet.addr_counter, 2);
        assert_eq!(wallet.addresses.len(), 2);
    }

    #[test]
    fn test_materialize_addresses_populates_ots_index_map_from_fixture_state() {
        let base = base_test_wallet();
        let mut wallet = WalletFile {
            master_sk: base.master_sk,
            addresses: base.addresses[..2].to_vec(),
            addr_counter: 2,
            notes: vec![],
            scanned: 0,
            ots_key_indices: std::collections::HashMap::new(),
            pending_spends: vec![],
            pending_deposits: vec![],
            deposit_nonce: 0,
        };

        wallet
            .materialize_addresses()
            .expect("fixture materialization should stay on cached state");
        assert_eq!(wallet.ots_key_indices.get(&0), Some(&0));
        assert_eq!(wallet.ots_key_indices.get(&1), Some(&0));
    }

    #[test]
    fn test_materialize_addresses_refreshes_ots_index_after_fixture_state_advance() {
        let mut wallet = test_wallet(1);
        assert_eq!(wallet.next_ots_key(0), 0);
        wallet.ots_key_indices.clear();

        wallet
            .materialize_addresses()
            .expect("fixture materialization should refresh cached LM-OTS index");

        assert_eq!(wallet.ots_key_indices.get(&0), Some(&1));
    }

    fn recompute_auth_root_from_path(leaf: F, key_idx: u32, pub_seed: &F, siblings: &[F]) -> F {
        let mut current = leaf;
        let mut idx = key_idx;
        for (level, sibling) in siblings.iter().enumerate() {
            let node_idx = idx >> 1;
            current = if idx & 1 == 0 {
                auth_tree_node_hash(pub_seed, level as u32, node_idx, &current, sibling)
            } else {
                auth_tree_node_hash(pub_seed, level as u32, node_idx, sibling, &current)
            };
            idx >>= 1;
        }
        current
    }

    fn small_reference_root_and_path(
        ask_j: &F,
        pub_seed: &F,
        depth: usize,
        target: u32,
    ) -> (F, Vec<F>) {
        let mut nodes: Vec<F> = (0..(1u32 << depth))
            .map(|idx| auth_leaf_hash_with_pub_seed(ask_j, pub_seed, idx))
            .collect();
        let mut idx = target as usize;
        let mut path = Vec::with_capacity(depth);

        for level in 0..depth {
            path.push(nodes[idx ^ 1]);
            let mut next = Vec::with_capacity(nodes.len() / 2);
            for (node_idx, pair) in nodes.chunks_exact(2).enumerate() {
                next.push(auth_tree_node_hash(
                    pub_seed,
                    level as u32,
                    node_idx as u32,
                    &pair[0],
                    &pair[1],
                ));
            }
            nodes = next;
            idx >>= 1;
        }

        (nodes[0], path)
    }

    #[test]
    fn test_auth_bds_from_index_matches_reference_path_small_depth() {
        let acc = derive_account(&felt_tag(b"wallet-bds-ref"));
        let ask_j = derive_ask(&acc.ask_base, 0);
        let pub_seed = derive_auth_pub_seed(&ask_j);
        let depth = 6usize;
        let k = 2usize;

        for next_index in [0u32, 1, 2, 5, 17, 31] {
            let (state, root) =
                AuthBdsState::from_index_with_params(&ask_j, &pub_seed, next_index, depth, k)
                    .expect("small-depth BDS state should build");
            let (reference_root, reference_path) =
                small_reference_root_and_path(&ask_j, &pub_seed, depth, next_index);
            let leaf = auth_leaf_hash_with_pub_seed(&ask_j, &pub_seed, next_index);
            let rebuilt_from_bds =
                recompute_auth_root_from_path(leaf, next_index, &pub_seed, state.current_path());
            let rebuilt_from_reference =
                recompute_auth_root_from_path(leaf, next_index, &pub_seed, &reference_path);

            assert_eq!(root, reference_root);
            assert_eq!(
                rebuilt_from_reference, root,
                "reference path must verify for key {}",
                next_index
            );
            assert_eq!(
                state.current_path(),
                reference_path.as_slice(),
                "BDS path bytes differ for key {}",
                next_index
            );
            assert_eq!(
                rebuilt_from_bds, root,
                "BDS path must verify for key {}",
                next_index
            );
        }
    }

    #[test]
    fn test_auth_bds_advance_matches_reference_sequence_small_depth() {
        let acc = derive_account(&felt_tag(b"wallet-bds-advance"));
        let ask_j = derive_ask(&acc.ask_base, 0);
        let pub_seed = derive_auth_pub_seed(&ask_j);
        let depth = 6usize;
        let k = 2usize;
        let (mut state, _) = AuthBdsState::from_index_with_params(&ask_j, &pub_seed, 0, depth, k)
            .expect("small-depth BDS state should build");

        for key_idx in 0u32..12 {
            let (_, reference_path) =
                small_reference_root_and_path(&ask_j, &pub_seed, depth, key_idx);
            let leaf = auth_leaf_hash_with_pub_seed(&ask_j, &pub_seed, key_idx);
            let rebuilt_from_bds =
                recompute_auth_root_from_path(leaf, key_idx, &pub_seed, state.current_path());
            let rebuilt_from_reference =
                recompute_auth_root_from_path(leaf, key_idx, &pub_seed, &reference_path);
            let expected_root = small_subtree_root(&ask_j, &pub_seed, 0, depth as u32);
            assert_eq!(
                rebuilt_from_reference, expected_root,
                "reference path must verify for key {}",
                key_idx
            );
            assert_eq!(
                state.current_path(),
                reference_path.as_slice(),
                "BDS path bytes differ for key {}",
                key_idx
            );
            assert_eq!(
                rebuilt_from_bds, expected_root,
                "BDS path must verify for key {}",
                key_idx
            );
            state
                .advance(&ask_j, &pub_seed)
                .expect("advance should succeed");
        }
    }

    #[test]
    fn test_auth_bds_exhausts_small_trees_with_odd_and_even_treehash_levels() {
        // BDS with depth - k odd (as for the production depth 15, k 2) used
        // to starve the top treehash instance and fail at key 2^(depth-1) - 1.
        let acc = derive_account(&felt_tag(b"wallet-bds-exhaust"));
        let ask_j = derive_ask(&acc.ask_base, 0);
        let pub_seed = derive_auth_pub_seed(&ask_j);
        for (depth, k) in [(5usize, 2usize), (6, 2), (7, 2), (7, 3)] {
            let (mut state, _) =
                AuthBdsState::from_index_with_params(&ask_j, &pub_seed, 0, depth, k)
                    .expect("small-depth BDS state should build");
            for key_idx in 0u32..(1u32 << depth) {
                let (_, reference_path) =
                    small_reference_root_and_path(&ask_j, &pub_seed, depth, key_idx);
                assert_eq!(
                    state.current_path(),
                    reference_path.as_slice(),
                    "BDS path differs at key {} (depth {}, k {})",
                    key_idx,
                    depth,
                    k
                );
                state.advance(&ask_j, &pub_seed).unwrap_or_else(|e| {
                    panic!(
                        "advance at key {} (depth {}, k {}): {}",
                        key_idx, depth, k, e
                    )
                });
            }
            assert_eq!(state.next_index, 1u32 << depth);
        }
    }

    #[test]
    #[ignore = "walks all 2^15 production keys; run with --release"]
    fn test_auth_bds_exhausts_production_tree() {
        let acc = derive_account(&felt_tag(b"wallet-bds-exhaust-prod"));
        let ask_j = derive_ask(&acc.ask_base, 0);
        let pub_seed = derive_auth_pub_seed(&ask_j);
        let (mut state, root) = allow_full_auth_rebuild(|| {
            AuthBdsState::from_index_with_params(&ask_j, &pub_seed, 0, AUTH_DEPTH, AUTH_BDS_K)
        })
        .expect("production BDS state should build");
        for key_idx in 0u32..(1u32 << AUTH_DEPTH) {
            let leaf = auth_leaf_hash_with_pub_seed(&ask_j, &pub_seed, key_idx);
            assert_eq!(
                recompute_auth_root_from_path(leaf, key_idx, &pub_seed, state.current_path()),
                root,
                "BDS path must verify for key {}",
                key_idx
            );
            state
                .advance(&ask_j, &pub_seed)
                .unwrap_or_else(|e| panic!("advance at key {}: {}", key_idx, e));
        }
    }

    #[test]
    fn test_reserve_next_auth_returns_path_bound_to_auth_root() {
        let mut w = test_wallet(1);
        let acc = w.account();
        let ask_j = derive_ask(&acc.ask_base, 0);
        let msg_hash = felt_tag(b"wallet-reserve-auth");

        let (key_idx, auth_root, auth_pub_seed, path) = w
            .reserve_next_auth(0)
            .expect("fixture address should reserve auth path");
        let sig = auth_sign(&ask_j, key_idx, &msg_hash);
        let leaf = auth_recover_leaf(&auth_pub_seed, key_idx, &msg_hash, &sig)
            .expect("fresh signature must recover a leaf");
        let recomputed = recompute_auth_root_from_path(leaf, key_idx, &auth_pub_seed, &path);

        assert_eq!(recomputed, auth_root);
        assert_eq!(w.ots_key_indices.get(&0), Some(&1));
    }

    #[test]
    fn test_reserve_next_auth_rejects_missing_address() {
        let mut w = test_wallet(0);
        let err = w
            .reserve_next_auth(0)
            .expect_err("missing address record should error");
        assert!(err.contains("missing address record 0"));
    }

    #[test]
    fn test_reserve_next_auth_rejects_exhausted_tree() {
        let mut w = test_wallet(1);
        w.addresses[0].bds = AuthBdsState {
            next_index: AUTH_TREE_SIZE as u32,
            auth_path: vec![],
            keep: vec![],
            treehash: vec![],
            retain: vec![],
        };

        let err = w
            .reserve_next_auth(0)
            .expect_err("exhausted LMS tree should error");
        assert!(err.contains("LMS keys exhausted for address 0"));
    }

    #[test]
    fn test_next_ots_key_is_monotonic() {
        let mut w = test_wallet(1);
        assert_eq!(w.next_ots_key(0), 0);
        assert_eq!(w.next_ots_key(0), 1);
        assert_eq!(w.next_ots_key(0), 2);
    }

    #[test]
    fn test_select_notes_rejects_insufficient_funds() {
        let mut w = test_wallet(0);
        w.notes = vec![
            Note {
                nk_spend: ZERO,
                nk_tag: ZERO,
                auth_root: ZERO,
                d_j: ZERO,
                v: 10,
                rseed: ZERO,
                cm: felt_tag(b"note-0"),
                index: 0,
                addr_index: 0,
                asset_id: ASSET_TEZ,
            },
            Note {
                nk_spend: ZERO,
                nk_tag: ZERO,
                auth_root: ZERO,
                d_j: ZERO,
                v: 15,
                rseed: ZERO,
                cm: felt_tag(b"note-1"),
                index: 1,
                addr_index: 0,
                asset_id: ASSET_TEZ,
            },
        ];

        let err = w.select_notes(40).expect_err("overspend should fail");
        // Phase E.7 generalised select_notes_of_asset → error string
        // now includes the asset label ("tez") between "insufficient"
        // and "funds".
        assert!(err.contains("insufficient") && err.contains("funds"));
    }

    #[test]
    fn test_select_notes_prefers_single_large_note_when_sufficient() {
        let mut w = test_wallet(0);
        w.notes = vec![
            Note {
                nk_spend: ZERO,
                nk_tag: ZERO,
                auth_root: ZERO,
                d_j: ZERO,
                v: 5,
                rseed: ZERO,
                cm: felt_tag(b"small-note"),
                index: 0,
                addr_index: 0,
                asset_id: ASSET_TEZ,
            },
            Note {
                nk_spend: ZERO,
                nk_tag: ZERO,
                auth_root: ZERO,
                d_j: ZERO,
                v: 40,
                rseed: ZERO,
                cm: felt_tag(b"large-note"),
                index: 1,
                addr_index: 0,
                asset_id: ASSET_TEZ,
            },
        ];

        let selected = w.select_notes(30).expect("selection should succeed");
        assert_eq!(selected, vec![1]);
    }

    #[test]
    fn test_select_notes_skips_pending_spends() {
        let mut w = test_wallet(1);
        let note_0 = wallet_note_for_address(&w, 0, 40, felt_tag(b"pending-note-0"), 0);
        let note_1 = wallet_note_for_address(&w, 0, 25, felt_tag(b"pending-note-1"), 1);
        let pending_nf = note_nullifier(&note_0);
        w.notes = vec![note_0, note_1];
        w.register_pending_spend(
            vec![pending_nf],
            "transfer 40".into(),
            Some("opHash".into()),
        );

        let selected = w
            .select_notes(20)
            .expect("unlocked note should still be selectable");
        assert_eq!(selected, vec![1]);

        let err = w
            .select_notes(30)
            .expect_err("pending note must not count toward spendable balance");
        assert!(err.contains("insufficient") && err.contains("funds"));
        assert_eq!(w.available_balance(), 25);
        assert_eq!(w.pending_outgoing_balance(), 40);
    }

    #[test]
    fn test_apply_scan_feed_deduplicates_new_notes_and_prunes_spent_ones() {
        let mut w = test_wallet(1);
        let existing = wallet_note_for_address(&w, 0, 40, felt_tag(b"wallet-scan-existing"), 5);
        let spent_nf = nullifier(&existing.nk_spend, &existing.cm, existing.index as u64);
        w.notes.push(existing.clone());

        let new_rseed = felt_tag(b"wallet-scan-new");
        let new_nm = note_memo_for_wallet_address(&w, 0, 25, new_rseed, Some(b"fresh"));
        let (alien_ek_v, _) = kem_keygen_from_seed(&[0x55; KEM_KEYGEN_SEED_BYTES]);
        let (alien_ek_d, _) = kem_keygen_from_seed(&[0x77; KEM_KEYGEN_SEED_BYTES]);
        let alien_nm = NoteMemo {
            index: 0,
            cm: felt_tag(b"wallet-scan-alien-cm"),
            enc: encrypt_note(
                77,
                &felt_tag(b"wallet-scan-alien"),
                None,
                &alien_ek_v,
                &alien_ek_d,
            ),
        };

        let feed = NotesFeedResp {
            notes: vec![
                NoteMemo {
                    index: new_nm.index,
                    cm: new_nm.cm,
                    enc: new_nm.enc.clone(),
                },
                NoteMemo {
                    index: new_nm.index,
                    cm: new_nm.cm,
                    enc: new_nm.enc.clone(),
                },
                alien_nm,
            ],
            next_cursor: 9,
        };

        let summary = apply_scan_feed(&mut w, &feed, vec![spent_nf], &Default::default());
        assert_eq!(
            summary.found, 1,
            "duplicate recovered notes must be coalesced"
        );
        assert_eq!(summary.spent, 1, "spent existing note must be pruned");
        assert_eq!(w.scanned, 9, "scan cursor must advance to feed cursor");
        assert_eq!(
            w.notes.len(),
            1,
            "only the fresh recoverable note should remain"
        );
        assert_eq!(w.notes[0].v, 25);
        assert_eq!(w.notes[0].cm, new_nm.cm);
    }
    #[test]
    fn test_apply_scan_feed_clears_confirmed_pending_spends() {
        let mut w = test_wallet(1);
        let existing = wallet_note_for_address(&w, 0, 40, felt_tag(b"wallet-scan-pending"), 5);
        let spent_nf = note_nullifier(&existing);
        w.notes.push(existing);
        w.register_pending_spend(vec![spent_nf], "transfer 40".into(), Some("opHash".into()));

        let feed = NotesFeedResp {
            notes: vec![],
            next_cursor: 6,
        };

        let summary = apply_scan_feed(&mut w, &feed, vec![spent_nf], &Default::default());
        assert_eq!(summary.spent, 1);
        assert_eq!(summary.confirmed_pending, 1);
        assert!(w.pending_spends.is_empty());
        assert!(w.notes.is_empty());
        assert_eq!(w.scanned, 6);
    }

    #[test]
    fn test_apply_scan_feed_prunes_drained_pool_after_recipient_cm_seen() {
        // After a successful shield, the wallet marks the pool's
        // PendingDeposit with `shielded_cm = Some(cm)`. The kernel
        // entry reads empty (best-effort delete after full drain),
        // but the wallet must keep the entry around until it has
        // *also* observed the recipient note in the rollup feed —
        // otherwise an offline wallet would discard the metadata it
        // needs if the shield message never lands. Once both signals
        // line up, sync prunes.
        let mut w = test_wallet(1);
        let pubkey_hash = felt_tag(b"scan-feed-prune-pkh");
        let blind = felt_tag(b"scan-feed-prune-blind");
        let auth_domain = felt_tag(b"scan-feed-prune-domain");
        let recipient_cm = felt_tag(b"scan-feed-prune-cm");

        w.pending_deposits.push(PendingDeposit {
            asset_id: ASSET_TEZ,
            pubkey_hash,
            blind,
            address_index: 0,
            auth_domain,
            amount: 100_000,
            operation_hash: Some("opAfterShield".into()),
            shielded_cm: Some(recipient_cm),
        });

        // First sync: kernel reports zero balance for the pool but
        // the recipient note is NOT yet in the feed → keep the entry.
        let pool_balances_drained: std::collections::HashMap<(F, F), u64> =
            std::collections::HashMap::new();
        let summary = apply_scan_feed(
            &mut w,
            &NotesFeedResp {
                notes: vec![],
                next_cursor: 1,
            },
            Vec::<F>::new(),
            &pool_balances_drained,
        );
        assert_eq!(
            summary.pruned_drained_pools, 0,
            "must not prune before observing the recipient cm in the feed"
        );
        assert_eq!(w.pending_deposits.len(), 1);

        // Second sync: kernel still reports zero balance and the
        // recipient cm is now in the feed → prune.
        let alien_nm = NoteMemo {
            index: 7,
            cm: recipient_cm,
            enc: encrypt_note(
                100_000,
                &felt_tag(b"prune-alien-rseed"),
                None,
                &kem_keygen_from_seed(&[0xAA; KEM_KEYGEN_SEED_BYTES]).0,
                &kem_keygen_from_seed(&[0xBB; KEM_KEYGEN_SEED_BYTES]).0,
            ),
        };
        let summary = apply_scan_feed(
            &mut w,
            &NotesFeedResp {
                notes: vec![alien_nm],
                next_cursor: 2,
            },
            Vec::<F>::new(),
            &pool_balances_drained,
        );
        assert_eq!(summary.pruned_drained_pools, 1);
        assert!(w.pending_deposits.is_empty());
    }

    /// Phase E.5 regression for W3: the PendingDeposit selector
    /// must filter by `(asset_id, pubkey_hash)`, not just
    /// `pubkey_hash`. After `cmd_recover_deposits`, the same
    /// pubkey_hash can correspond to two PendingDeposits (one tez,
    /// one FA2 — see the bug #2 fix which requires both pools at the
    /// same key). Without the asset filter the selector silently
    /// returns the first match, which is asset-correct today only
    /// because the returned fields are asset-independent — a future
    /// field that becomes asset-dependent would silently regress.
    #[test]
    fn test_select_pending_deposit_by_asset_and_pubkey_hash_distinguishes_assets() {
        let mut w = test_wallet(1);
        let pubkey_hash = felt_tag(b"select-pending-pkh");
        let blind = felt_tag(b"select-pending-blind");
        let auth_domain = felt_tag(b"select-pending-domain");
        let fa2_asset = derive_asset_id("KT1SelectPendingFA2");
        assert_ne!(fa2_asset, ASSET_TEZ);

        // Push a tez pool first, then an FA2 pool at the same
        // pubkey_hash. Without asset filtering the selector would
        // always return the tez entry.
        w.pending_deposits.push(PendingDeposit {
            asset_id: ASSET_TEZ,
            pubkey_hash,
            blind,
            address_index: 0,
            auth_domain,
            amount: 100,
            operation_hash: Some("opTez".into()),
            shielded_cm: None,
        });
        w.pending_deposits.push(PendingDeposit {
            asset_id: fa2_asset,
            pubkey_hash,
            blind,
            address_index: 0,
            auth_domain,
            amount: 200,
            operation_hash: Some("opFA2".into()),
            shielded_cm: None,
        });

        let tez_match =
            select_pending_deposit_by_asset_and_pubkey_hash(&w, &ASSET_TEZ, &pubkey_hash)
                .expect("tez pool must be found");
        assert_eq!(tez_match.asset_id, ASSET_TEZ);
        assert_eq!(tez_match.amount, 100);

        let fa2_match =
            select_pending_deposit_by_asset_and_pubkey_hash(&w, &fa2_asset, &pubkey_hash)
                .expect("FA2 pool must be found");
        assert_eq!(fa2_match.asset_id, fa2_asset);
        assert_eq!(fa2_match.amount, 200);

        // A third asset for the same pubkey_hash that the wallet
        // doesn't track must produce a clear error, not silently
        // resolve to one of the others.
        let third_asset = derive_asset_id("KT1SelectPendingThird");
        let err = select_pending_deposit_by_asset_and_pubkey_hash(&w, &third_asset, &pubkey_hash)
            .unwrap_err();
        assert!(
            err.contains("is not tracked"),
            "error message must indicate the pool isn't tracked: {}",
            err,
        );
    }

    /// Phase E.5 regression for W4: stamping `shielded_cm` after a
    /// successful shield must only touch PendingDeposits whose
    /// `(asset_id, pubkey_hash)` matches the shield request. Without
    /// the asset filter, an FA2 shield would also stamp the tez
    /// PendingDeposit at the same pubkey_hash (used as the
    /// producer-fee tez pool — see bug #2 fix), and `apply_scan_feed`
    /// would later prune the still-funded tez record on observing
    /// the FA2 shield's cm in the feed.
    #[test]
    fn test_shielded_cm_stamping_isolates_assets_at_same_pubkey_hash() {
        // Reproduce the bug-prone state: tez + FA2 PendingDeposits at
        // the same pubkey_hash. Then apply the shield's stamping
        // filter manually and assert only the FA2 record gets
        // stamped.
        let pubkey_hash = felt_tag(b"stamp-isolation-pkh");
        let fa2_asset = derive_asset_id("KT1StampIsolationFA2");
        let mut deposits = vec![
            PendingDeposit {
                asset_id: ASSET_TEZ,
                pubkey_hash,
                blind: felt_tag(b"stamp-tez-blind"),
                address_index: 0,
                auth_domain: felt_tag(b"stamp-domain"),
                amount: 50,
                operation_hash: None,
                shielded_cm: None,
            },
            PendingDeposit {
                asset_id: fa2_asset,
                pubkey_hash,
                blind: felt_tag(b"stamp-fa2-blind"),
                address_index: 0,
                auth_domain: felt_tag(b"stamp-domain"),
                amount: 100,
                operation_hash: None,
                shielded_cm: None,
            },
        ];

        // This is the exact filter expression cmd_shield uses
        // after submitting an FA2 shield to the operator.
        let asset_id = fa2_asset;
        let cm = felt_tag(b"stamp-shield-cm");
        for p in deposits
            .iter_mut()
            .filter(|p| p.asset_id == asset_id && p.pubkey_hash == pubkey_hash)
        {
            p.shielded_cm = Some(cm);
        }

        assert_eq!(
            deposits[0].shielded_cm, None,
            "tez PendingDeposit at same pubkey_hash must NOT be stamped by an FA2 shield",
        );
        assert_eq!(
            deposits[1].shielded_cm,
            Some(cm),
            "FA2 PendingDeposit must be stamped with the shield's cm",
        );
    }

    /// Phase E.5 regression for the demo HTTP `cmd_scan` FA2 prune
    /// hazard. `fetch_pool_balances_http` previously skipped non-tez
    /// PendingDeposits silently — absent from the returned map. The
    /// downstream prune predicate then reads `absent → 0 →
    /// drained_on_chain = true`, so an FA2 PendingDeposit whose
    /// recipient cm had been observed would be silently pruned
    /// despite being still funded on-chain. Production
    /// `cmd_sync` is unaffected (asset-aware RPC); the fix
    /// makes the demo path refuse to run when any non-tez entry is
    /// present rather than silently mis-prune.
    #[test]
    fn test_fetch_pool_balances_http_refuses_non_tez_pending_deposit() {
        let pubkey_hash = felt_tag(b"fetch-pool-fa2-pkh");
        let fa2_asset = derive_asset_id("KT1FetchPoolFA2");
        let pending = vec![PendingDeposit {
            asset_id: fa2_asset,
            pubkey_hash,
            blind: felt_tag(b"fetch-pool-fa2-blind"),
            address_index: 0,
            auth_domain: felt_tag(b"fetch-pool-fa2-domain"),
            amount: 100,
            operation_hash: None,
            shielded_cm: None,
        }];

        // Use an unreachable ledger URL — the function must fail at
        // the asset-check BEFORE any HTTP call.
        let err =
            fetch_pool_balances_http("http://invalid.example.tzel-test:0", &pending).unwrap_err();
        assert!(
            err.contains("tez-only") && err.contains("tzel-wallet sync"),
            "expected the asset-mismatch error pointing at sync; got: {}",
            err,
        );
    }

    /// Mirror positive case: a tez-only PendingDeposit list passes
    /// the asset check (and will fail later at the HTTP layer because
    /// the URL is unreachable, but it must not fail at the
    /// asset-check step).
    #[test]
    fn test_fetch_pool_balances_http_accepts_tez_only() {
        let pending = vec![PendingDeposit {
            asset_id: ASSET_TEZ,
            pubkey_hash: felt_tag(b"fetch-pool-tez-pkh"),
            blind: felt_tag(b"fetch-pool-tez-blind"),
            address_index: 0,
            auth_domain: felt_tag(b"fetch-pool-tez-domain"),
            amount: 100,
            operation_hash: None,
            shielded_cm: None,
        }];

        let err =
            fetch_pool_balances_http("http://invalid.example.tzel-test:0", &pending).unwrap_err();
        // Must surface an HTTP failure, NOT the asset-check error.
        assert!(
            !err.contains("tez-only"),
            "tez-only pending must not trigger the asset-check error; got: {}",
            err,
        );
    }

    #[test]
    fn test_apply_scan_feed_keeps_funded_pool_even_when_cm_observed() {
        // Defensive: a pool with a positive kernel-side balance is
        // never pruned, even if its `shielded_cm` happens to also
        // appear in the feed (e.g., a dust attacker top-up after our
        // shield landed). The wallet may still want to drain the
        // residue.
        let mut w = test_wallet(1);
        let pubkey_hash = felt_tag(b"scan-feed-keep-pkh");
        let cm = felt_tag(b"scan-feed-keep-cm");
        w.pending_deposits.push(PendingDeposit {
            asset_id: ASSET_TEZ,
            pubkey_hash,
            blind: felt_tag(b"scan-feed-keep-blind"),
            address_index: 0,
            auth_domain: felt_tag(b"scan-feed-keep-domain"),
            amount: 100,
            operation_hash: None,
            shielded_cm: Some(cm),
        });
        let mut pool_balances = std::collections::HashMap::new();
        pool_balances.insert((ASSET_TEZ, pubkey_hash), 42u64);
        let alien_nm = NoteMemo {
            index: 0,
            cm,
            enc: encrypt_note(
                100,
                &felt_tag(b"keep-alien-rseed"),
                None,
                &kem_keygen_from_seed(&[0xAA; KEM_KEYGEN_SEED_BYTES]).0,
                &kem_keygen_from_seed(&[0xBB; KEM_KEYGEN_SEED_BYTES]).0,
            ),
        };
        let summary = apply_scan_feed(
            &mut w,
            &NotesFeedResp {
                notes: vec![alien_nm],
                next_cursor: 1,
            },
            Vec::<F>::new(),
            &pool_balances,
        );
        assert_eq!(summary.pruned_drained_pools, 0);
        assert_eq!(w.pending_deposits.len(), 1);
    }

    #[test]
    fn test_apply_scan_feed_prunes_multi_stage_drain_after_residue_shield() {
        // Multi-stage drain: a pool with two distinct shields against
        // it (legitimate — `core` explicitly supports it via
        // `test_apply_shield_two_distinct_shields_can_share_one_pool`).
        // The wallet records `shielded_cm = Some(cm1)` after the first
        // shield, then overwrites it to `Some(cm2)` after the second.
        // Across two sync runs (one each between the shields, one
        // after the residue is drained), apply_scan_feed must:
        //   sync 1: see cm1, but pool still has balance → keep entry.
        //   sync 2: see cm2, pool drained → prune entry.
        //
        // This pinned forever in the prior implementation because
        // (a) the wallet only updated `shielded_cm` when it was
        // `None` and (b) sync 2's known-cm set was the incremental
        // feed only, so cm1 (last seen in sync 1) never appeared
        // alongside the drained signal.
        let mut w = test_wallet(1);
        let pubkey_hash = felt_tag(b"multi-stage-pkh");

        // First shield: set shielded_cm to cm1.
        let cm1 = felt_tag(b"multi-stage-cm-1");
        w.pending_deposits.push(PendingDeposit {
            asset_id: ASSET_TEZ,
            pubkey_hash,
            blind: felt_tag(b"multi-stage-blind"),
            address_index: 0,
            auth_domain: felt_tag(b"multi-stage-domain"),
            amount: 200_000,
            operation_hash: Some("opShield1".into()),
            shielded_cm: Some(cm1),
        });

        // Sync 1: cm1 in feed, pool balance > 0 → keep.
        let mut pool_balances = std::collections::HashMap::new();
        pool_balances.insert((ASSET_TEZ, pubkey_hash), 80_000u64);
        let nm1 = NoteMemo {
            index: 0,
            cm: cm1,
            enc: encrypt_note(
                100_000,
                &felt_tag(b"multi-stage-rseed1"),
                None,
                &kem_keygen_from_seed(&[0xAA; KEM_KEYGEN_SEED_BYTES]).0,
                &kem_keygen_from_seed(&[0xBB; KEM_KEYGEN_SEED_BYTES]).0,
            ),
        };
        let summary = apply_scan_feed(
            &mut w,
            &NotesFeedResp {
                notes: vec![nm1],
                next_cursor: 1,
            },
            Vec::<F>::new(),
            &pool_balances,
        );
        assert_eq!(
            summary.pruned_drained_pools, 0,
            "must not prune while pool still has balance"
        );
        assert_eq!(w.pending_deposits.len(), 1);

        // Second shield: overwrite shielded_cm to cm2.
        let cm2 = felt_tag(b"multi-stage-cm-2");
        for p in w
            .pending_deposits
            .iter_mut()
            .filter(|p| p.pubkey_hash == pubkey_hash)
        {
            p.shielded_cm = Some(cm2);
        }

        // Sync 2: cm2 in feed (cm1 is in past sync's notes only),
        // pool balance == 0 → must prune.
        let pool_balances_drained: std::collections::HashMap<(F, F), u64> =
            std::collections::HashMap::new();
        let nm2 = NoteMemo {
            index: 1,
            cm: cm2,
            enc: encrypt_note(
                80_000,
                &felt_tag(b"multi-stage-rseed2"),
                None,
                &kem_keygen_from_seed(&[0xCC; KEM_KEYGEN_SEED_BYTES]).0,
                &kem_keygen_from_seed(&[0xDD; KEM_KEYGEN_SEED_BYTES]).0,
            ),
        };
        let summary = apply_scan_feed(
            &mut w,
            &NotesFeedResp {
                notes: vec![nm2],
                next_cursor: 2,
            },
            Vec::<F>::new(),
            &pool_balances_drained,
        );
        assert_eq!(
            summary.pruned_drained_pools, 1,
            "drained pool with cm2 in feed must prune even though cm1 was the original cm"
        );
        assert!(w.pending_deposits.is_empty());
    }

    #[test]
    fn test_apply_scan_feed_prunes_drained_pool_via_cumulative_state() {
        // Bulletproof against the scenario where a user runs sync
        // twice: the first run absorbs the recipient cm into
        // `w.notes` while the pool was still funded; the second run
        // has an empty feed (cursor advanced past cm) but observes
        // that the pool has now been drained on chain. Pruning must
        // still fire on the second run because `w.notes` is the
        // cumulative source-of-truth for observed cms.
        let mut w = test_wallet(1);
        let pubkey_hash = felt_tag(b"two-syncs-pkh");
        let recipient_rseed = felt_tag(b"two-syncs-rseed");
        // Build a recoverable recipient note for address 0.
        let new_nm = note_memo_for_wallet_address(&w, 0, 100_000, recipient_rseed, None);
        let cm = new_nm.cm;
        w.pending_deposits.push(PendingDeposit {
            asset_id: ASSET_TEZ,
            pubkey_hash,
            blind: felt_tag(b"two-syncs-blind"),
            address_index: 0,
            auth_domain: felt_tag(b"two-syncs-domain"),
            amount: 100_000,
            operation_hash: Some("opShield".into()),
            shielded_cm: Some(cm),
        });

        // Sync 1: cm in feed, pool still funded (residual or stale
        // read) → don't prune; cm gets absorbed into w.notes.
        let mut pool_balances_funded = std::collections::HashMap::new();
        pool_balances_funded.insert((ASSET_TEZ, pubkey_hash), 50u64);
        let summary = apply_scan_feed(
            &mut w,
            &NotesFeedResp {
                notes: vec![new_nm],
                next_cursor: 1,
            },
            Vec::<F>::new(),
            &pool_balances_funded,
        );
        assert_eq!(summary.pruned_drained_pools, 0);
        assert_eq!(w.pending_deposits.len(), 1);
        assert!(w.notes.iter().any(|n| n.cm == cm));

        // Sync 2: empty feed, pool drained. Without cumulative cm
        // tracking the entry would stay pinned. With it, w.notes
        // still contains cm → prune.
        let pool_balances_drained: std::collections::HashMap<(F, F), u64> =
            std::collections::HashMap::new();
        let summary = apply_scan_feed(
            &mut w,
            &NotesFeedResp {
                notes: vec![],
                next_cursor: 2,
            },
            Vec::<F>::new(),
            &pool_balances_drained,
        );
        assert_eq!(
            summary.pruned_drained_pools, 1,
            "second sync with empty feed must still prune via cumulative w.notes"
        );
        assert!(w.pending_deposits.is_empty());
    }

    #[test]
    fn test_apply_scan_feed_drops_newly_recovered_note_if_already_nullified() {
        let mut w = test_wallet(1);
        let new_rseed = felt_tag(b"wallet-scan-new-spent");
        let new_nm = note_memo_for_wallet_address(&w, 0, 19, new_rseed, None);
        let recovered = w
            .try_recover_note(&new_nm)
            .expect("fixture note should recover for nullifier check");
        let spent_nf = nullifier(&recovered.nk_spend, &recovered.cm, recovered.index as u64);

        let feed = NotesFeedResp {
            notes: vec![new_nm],
            next_cursor: 4,
        };

        let summary = apply_scan_feed(&mut w, &feed, vec![spent_nf], &Default::default());
        assert_eq!(
            summary.found, 1,
            "recovered note is discovered before spent pruning"
        );
        assert_eq!(
            summary.spent, 1,
            "nullified recovered note must be removed immediately"
        );
        assert!(
            w.notes.is_empty(),
            "nullified note must not remain in wallet state"
        );
        assert_eq!(w.scanned, 4);
    }

    #[test]
    fn test_next_ots_key_exhausts_at_last_leaf() {
        let mut w = test_wallet(1);
        let last_idx = (AUTH_TREE_SIZE - 1) as u32;
        w.addresses[0].bds = AuthBdsState {
            next_index: last_idx,
            auth_path: vec![ZERO; AUTH_DEPTH],
            keep: vec![FeltSlot::none(); AUTH_DEPTH],
            treehash: (0..(AUTH_DEPTH - AUTH_BDS_K))
                .map(TreeHashState::new)
                .collect(),
            retain: vec![RetainLevel::default(); AUTH_DEPTH],
        };
        w.ots_key_indices.insert(0, last_idx);
        assert_eq!(w.next_ots_key(0), last_idx);
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = w.next_ots_key(0);
        }));
        assert!(panic.is_err(), "LM-OTS key exhaustion must panic");
    }

    #[test]
    fn test_transfer_skip_proof_multiple_inputs_uses_preseeded_change_address() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();
        let recipient_path = dir.path().join("recipient.json");
        let recipient_path_str = recipient_path.to_str().unwrap();

        let mut w = test_wallet(2);
        w.addr_counter = 1;
        w.notes = vec![
            wallet_note_for_address(&w, 0, 40, felt_tag(b"wallet-transfer-note-0"), 7),
            wallet_note_for_address(&w, 0, 25, felt_tag(b"wallet-transfer-note-1"), 11),
        ];
        save_wallet(wallet_path_str, &w).expect("wallet should save");

        let recipient = payment_address_for_wallet_address(&w, 0);
        std::fs::write(
            &recipient_path,
            serde_json::to_string_pretty(&recipient).expect("serialize recipient address"),
        )
        .expect("write recipient address");

        let expected_nullifiers: std::collections::HashSet<F> = w
            .notes
            .iter()
            .map(|n| nullifier(&n.nk_spend, &n.cm, n.index as u64))
            .collect();
        let change_addr = w.addresses[1].clone();
        let producer_address = payment_address_for_wallet_address(&w, 0);
        let (_ek_v0, dk_v0, _ek_d0, dk_d0) = w.kem_keys(0);
        let (_ek_v1, dk_v1, _ek_d1, dk_d1) = w.kem_keys(1);

        let ledger_root = felt_tag(b"wallet-transfer-root");
        let recipient = load_address(recipient_path_str).expect("recipient should load");
        let mut loaded = load_wallet(wallet_path_str).expect("wallet should reload");
        let prepared = prepare_transfer_skip_proof(
            &mut loaded,
            ledger_root,
            &recipient,
            50,
            0,
            1,
            &producer_address,
            Some("memo-1"),
        )
        .expect("skip-proof transfer request should build");
        save_wallet(wallet_path_str, &loaded).expect("wallet should save before submit");
        let req = &prepared.req;

        assert_eq!(req.root, ledger_root);
        assert_eq!(
            req.nullifiers
                .iter()
                .copied()
                .collect::<std::collections::HashSet<F>>(),
            expected_nullifiers
        );
        assert!(matches!(&req.proof, Proof::TrustMeBro));

        assert!(detect(&req.enc_1, &dk_d0));
        let (recipient_value, recipient_rseed, recipient_memo) =
            decrypt_memo(&req.enc_1, &dk_v0).expect("recipient note should decrypt");
        assert_eq!(recipient_value, 50);
        assert_eq!(&recipient_memo[..6], b"memo-1");
        let recipient_otag = owner_tag(
            &recipient.auth_root,
            &recipient.auth_pub_seed,
            &recipient.nk_tag,
        );
        assert_eq!(
            commit(
                &recipient.d_j,
                recipient_value,
                &ASSET_TEZ,
                &derive_rcm(&recipient_rseed),
                &recipient_otag
            ),
            req.cm_1
        );

        assert!(detect(&req.enc_2, &dk_d1));
        let (change_value, change_rseed, change_memo) =
            decrypt_memo(&req.enc_2, &dk_v1).expect("change note should decrypt");
        assert_eq!(change_value, 14);
        assert_eq!(change_memo[0], 0xF6);
        let change_otag = owner_tag(
            &change_addr.auth_root,
            &change_addr.auth_pub_seed,
            &change_addr.nk_tag,
        );
        assert_eq!(
            commit(
                &change_addr.d_j,
                change_value,
                &ASSET_TEZ,
                &derive_rcm(&change_rseed),
                &change_otag
            ),
            req.cm_2
        );

        // Phase C: req.cm_3 / req.enc_3 are now the zero-value change_2
        // placeholder (owned by the change address); the producer fee
        // moved to cm_4 / enc_4.
        assert!(detect(&req.enc_3, &dk_d1));
        let (change_2_value, change_2_rseed, _change_2_memo) =
            decrypt_memo(&req.enc_3, &dk_v1).expect("change_2 note should decrypt");
        assert_eq!(change_2_value, 0);
        assert_eq!(
            commit(
                &change_addr.d_j,
                change_2_value,
                &ASSET_TEZ,
                &derive_rcm(&change_2_rseed),
                &change_otag
            ),
            req.cm_3
        );

        assert!(detect(&req.enc_4, &dk_d0));
        let (producer_value, producer_rseed, producer_memo) =
            decrypt_memo(&req.enc_4, &dk_v0).expect("producer note should decrypt");
        assert_eq!(producer_value, 1);
        assert_eq!(&producer_memo[..3], b"dal");
        let producer_otag = owner_tag(
            &producer_address.auth_root,
            &producer_address.auth_pub_seed,
            &producer_address.nk_tag,
        );
        assert_eq!(
            commit(
                &producer_address.d_j,
                producer_value,
                &ASSET_TEZ,
                &derive_rcm(&producer_rseed),
                &producer_otag
            ),
            req.cm_4
        );

        finalize_successful_spend(wallet_path_str, &mut loaded, &prepared.selected)
            .expect("wallet should finalize");

        let finalized = load_wallet(wallet_path_str).expect("wallet should reload");
        assert!(finalized.notes.is_empty(), "spent notes should be removed");
        assert_eq!(finalized.addr_counter, 2);
        assert_eq!(finalized.addresses.len(), 2);
    }

    #[test]
    fn test_unshield_skip_proof_multiple_inputs_uses_preseeded_change_address() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();

        let mut w = test_wallet(2);
        w.addr_counter = 1;
        w.notes = vec![
            wallet_note_for_address(&w, 0, 35, felt_tag(b"wallet-unshield-note-0"), 5),
            wallet_note_for_address(&w, 0, 30, felt_tag(b"wallet-unshield-note-1"), 9),
        ];
        save_wallet(wallet_path_str, &w).expect("wallet should save");

        let expected_nullifiers: std::collections::HashSet<F> = w
            .notes
            .iter()
            .map(|n| nullifier(&n.nk_spend, &n.cm, n.index as u64))
            .collect();
        let change_addr = w.addresses[1].clone();
        let producer_address = payment_address_for_wallet_address(&w, 0);
        let (_ek_v0, dk_v0, _ek_d0, dk_d0) = w.kem_keys(0);
        let (_ek_v1, dk_v1, _ek_d1, dk_d1) = w.kem_keys(1);

        let ledger_root = felt_tag(b"wallet-unshield-root");
        let mut loaded = load_wallet(wallet_path_str).expect("wallet should reload");
        let prepared = prepare_unshield_skip_proof(
            &mut loaded,
            ledger_root,
            50,
            0,
            1,
            &producer_address,
            "bob",
        )
        .expect("skip-proof unshield request should build");
        save_wallet(wallet_path_str, &loaded).expect("wallet should save before submit");
        let req = &prepared.req;

        assert_eq!(req.root, ledger_root);
        assert_eq!(req.v_pub, 50);
        assert_eq!(req.recipient, "bob");
        assert_eq!(
            req.nullifiers
                .iter()
                .copied()
                .collect::<std::collections::HashSet<F>>(),
            expected_nullifiers
        );
        assert!(matches!(&req.proof, Proof::TrustMeBro));
        assert_ne!(req.cm_change, ZERO);

        let enc_change = req
            .enc_change
            .as_ref()
            .expect("change note should be present");
        assert!(detect(enc_change, &dk_d1));
        let (change_value, change_rseed, change_memo) =
            decrypt_memo(enc_change, &dk_v1).expect("change note should decrypt");
        assert_eq!(change_value, 14);
        assert_eq!(change_memo[0], 0xF6);
        let change_otag = owner_tag(
            &change_addr.auth_root,
            &change_addr.auth_pub_seed,
            &change_addr.nk_tag,
        );
        assert_eq!(
            commit(
                &change_addr.d_j,
                change_value,
                &ASSET_TEZ,
                &derive_rcm(&change_rseed),
                &change_otag
            ),
            req.cm_change
        );

        assert!(detect(&req.enc_fee, &dk_d0));
        let (producer_value, producer_rseed, producer_memo) =
            decrypt_memo(&req.enc_fee, &dk_v0).expect("producer note should decrypt");
        assert_eq!(producer_value, 1);
        assert_eq!(&producer_memo[..3], b"dal");
        let producer_otag = owner_tag(
            &producer_address.auth_root,
            &producer_address.auth_pub_seed,
            &producer_address.nk_tag,
        );
        assert_eq!(
            commit(
                &producer_address.d_j,
                producer_value,
                &ASSET_TEZ,
                &derive_rcm(&producer_rseed),
                &producer_otag
            ),
            req.cm_fee
        );

        finalize_successful_spend(wallet_path_str, &mut loaded, &prepared.selected)
            .expect("wallet should finalize");

        let finalized = load_wallet(wallet_path_str).expect("wallet should reload");
        assert!(finalized.notes.is_empty(), "spent notes should be removed");
        assert_eq!(finalized.addr_counter, 2);
        assert_eq!(finalized.addresses.len(), 2);
    }

    #[test]
    fn test_transfer_persists_ots_state_before_proving() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();

        let (mut w, cm) = wallet_with_single_note(50);
        w.addr_counter = 2;
        w.addresses = test_wallet(2).addresses;
        save_wallet(wallet_path_str, &w).expect("wallet should save");
        let mut loaded = load_wallet(wallet_path_str).expect("wallet should reload");
        let _key_idx = loaded.next_ots_key(0);
        let args = vec![felt_u64_to_hex(0)];

        let pc = ProveConfig {
            skip_proof: false,
            reprove_bin: "/definitely/missing/reprove".into(),
            executables_dir: "cairo/target/dev".into(),
            proving_service_url: None,
        };
        let err =
            persist_wallet_and_make_proof(wallet_path_str, &loaded, &pc, "run_transfer", &args)
                .unwrap_err();

        assert!(
            err.contains("reprove failed to start"),
            "unexpected error: {}",
            err
        );
        let loaded = load_wallet(wallet_path_str).expect("wallet should reload");
        assert_eq!(
            loaded.addr_counter, 2,
            "change address reservation must persist"
        );
        assert_eq!(
            loaded.ots_key_indices.get(&0),
            Some(&1),
            "consumed LM-OTS leaf must persist across proving failure"
        );
        assert_eq!(loaded.notes[0].cm, cm);
    }

    #[test]
    fn test_unshield_persists_ots_state_before_proving() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();

        let (mut w, cm) = wallet_with_single_note(50);
        w.addr_counter = 2;
        w.addresses = test_wallet(2).addresses;
        save_wallet(wallet_path_str, &w).expect("wallet should save");
        let mut loaded = load_wallet(wallet_path_str).expect("wallet should reload");
        let _key_idx = loaded.next_ots_key(0);
        let args = vec![felt_u64_to_hex(0)];

        let pc = ProveConfig {
            skip_proof: false,
            reprove_bin: "/definitely/missing/reprove".into(),
            executables_dir: "cairo/target/dev".into(),
            proving_service_url: None,
        };
        let err =
            persist_wallet_and_make_proof(wallet_path_str, &loaded, &pc, "run_unshield", &args)
                .unwrap_err();

        assert!(
            err.contains("reprove failed to start"),
            "unexpected error: {}",
            err
        );
        let loaded = load_wallet(wallet_path_str).expect("wallet should reload");
        assert_eq!(
            loaded.addr_counter, 2,
            "change address reservation must persist"
        );
        assert_eq!(
            loaded.ots_key_indices.get(&0),
            Some(&1),
            "consumed LM-OTS leaf must persist across proving failure"
        );
        assert_eq!(loaded.notes[0].cm, cm);
    }
}

fn cmd_balance(path: &str) -> Result<(), String> {
    let w = load_wallet(path)?;
    let pending = w.pending_nullifier_set();

    // Per-asset breakdown. Tez first, then any FA2 assets in the
    // wallet's note set. The single-line "Private balance: <n>"
    // summary is kept for backward-compat with consumers (scripts,
    // downstream wallets) that grep for it — it remains the tez
    // total when the wallet only holds tez.
    let totals = w.balance_by_asset();
    let available = w.available_balance_by_asset();
    let avail_map: std::collections::HashMap<F, u128> = available.iter().cloned().collect();

    let tez_total = totals
        .iter()
        .find(|(asset, _)| *asset == ASSET_TEZ)
        .map(|(_, v)| *v)
        .unwrap_or(0);
    let tez_available = avail_map.get(&ASSET_TEZ).copied().unwrap_or(0);

    println!("Private balance: {}", tez_total);
    if !w.pending_spends.is_empty() {
        println!("Private available: {}", tez_available);
        println!("Pending outgoing: {}", w.tez_pending_outgoing_balance());
        println!("Pending operations: {}", w.pending_spends.len());
    }

    let has_fa2 = totals.iter().any(|(asset, _)| *asset != ASSET_TEZ);
    if has_fa2 {
        println!("Per-asset balance:");
        for (asset, total) in &totals {
            let avail = avail_map.get(asset).copied().unwrap_or(0);
            let label = if *asset == ASSET_TEZ {
                "tez".to_string()
            } else {
                hex::encode(asset)
            };
            if !w.pending_spends.is_empty() && avail != *total {
                println!("  {}: {} (available: {})", label, total, avail);
            } else {
                println!("  {}: {}", label, total);
            }
        }
    }

    println!("Notes: {}", w.notes.len());
    for (i, n) in w.notes.iter().enumerate() {
        let asset_tag = if n.asset_id == ASSET_TEZ {
            "tez".to_string()
        } else {
            format!("asset {}", short(&n.asset_id))
        };
        println!(
            "  [{}] v={} {} cm={} index={}{}",
            i,
            n.v,
            asset_tag,
            short(&n.cm),
            n.index,
            if pending.contains(&note_nullifier(n)) {
                " pending"
            } else {
                ""
            }
        );
    }
    Ok(())
}

fn cmd_user_balance(path: &str) -> Result<(), String> {
    let w = load_wallet(path)?;
    user_out!(
        json: { "private_available" => w.tez_available_balance() },
        human: "Private available: {}", w.tez_available_balance()
    );
    user_out!(
        json: { "private_tracked_total" => w.tez_balance() },
        human: "Private tracked total: {}", w.tez_balance()
    );
    user_out!(
        json: { "private_pending_outgoing" => w.tez_pending_outgoing_balance() },
        human: "Private pending outgoing: {}", w.tez_pending_outgoing_balance()
    );
    let totals = w.balance_by_asset();
    let available = w.available_balance_by_asset();
    let avail_map: std::collections::HashMap<F, u128> = available.iter().cloned().collect();
    if totals.iter().any(|(asset, _)| *asset != ASSET_TEZ) {
        if json_mode() {
            let by_asset: Vec<serde_json::Value> = totals
                .iter()
                .map(|(asset, total)| {
                    let avail = avail_map.get(asset).copied().unwrap_or(0);
                    serde_json::json!({
                        "asset_id": hex::encode(asset),
                        "total": total,
                        "available": avail,
                    })
                })
                .collect();
            user_json_put("balances_by_asset", serde_json::Value::Array(by_asset));
        } else {
            println!("Per-asset balance:");
            for (asset, total) in &totals {
                let avail = avail_map.get(asset).copied().unwrap_or(0);
                let label = if *asset == ASSET_TEZ {
                    "tez".to_string()
                } else {
                    hex::encode(asset)
                };
                println!("  {}: {} (available: {})", label, total, avail);
            }
        }
    }
    user_out!(
        json: { "tracked_notes" => w.notes.len() },
        human: "Tracked notes: {}", w.notes.len()
    );
    user_out!(
        json: { "pending_operations" => w.pending_spends.len() },
        human: "Pending operations: {}", w.pending_spends.len()
    );

    let profile_path = default_network_profile_path(path);
    if profile_path.exists() {
        let profile = load_network_profile(&profile_path)?;
        let zone = zone::zone_state(&profile);
        let balances = load_pool_balances(&zone, zone.head()?, &w.pending_deposits)?;
        print_deposit_pool_summary(&w, &balances);
    }
    Ok(())
}

/// Three-way deposit-pool tally: funded (positive kernel balance),
/// awaiting on-chain credit (no balance and we have not submitted a
/// shield), and drained-pending-prune (no balance because we already
/// shielded; sync clears these once the recipient note has been
/// observed in the tree).
fn print_deposit_pool_summary(w: &WalletFile, balances: &std::collections::HashMap<(F, F), u64>) {
    let funded_count = balances.len();
    let total_tez_funded: u64 = balances
        .iter()
        .filter(|((asset, _), _)| *asset == ASSET_TEZ)
        .map(|(_, bal)| *bal)
        .sum();
    let mut drained_pending_scan = 0usize;
    let mut awaiting_credit = 0usize;
    for p in &w.pending_deposits {
        if balances.contains_key(&(p.asset_id, p.pubkey_hash)) {
            continue;
        }
        if p.shielded_cm.is_some() {
            drained_pending_scan += 1;
        } else {
            awaiting_credit += 1;
        }
    }
    user_out!(
        json: {
            "deposit_pools_funded" => funded_count,
            "deposit_pools_total_mutez" => total_tez_funded,
            "deposit_pools_awaiting_credit" => awaiting_credit,
            "deposit_pools_drained_pending_prune" => drained_pending_scan,
        },
        human: "Deposit pools: {} funded, total balance {} mutez",
        funded_count, total_tez_funded
    );
    let mut fa2_funded: std::collections::BTreeMap<F, u64> = std::collections::BTreeMap::new();
    for ((asset, _), bal) in balances {
        if *asset != ASSET_TEZ {
            *fa2_funded.entry(*asset).or_insert(0) += *bal;
        }
    }
    if !fa2_funded.is_empty() && !json_mode() {
        for (asset, total) in fa2_funded {
            println!(
                "Deposit pools (asset {}): {} units",
                hex::encode(asset),
                total
            );
        }
    }
    if awaiting_credit > 0 && !json_mode() {
        println!(
            "Deposit pools awaiting on-chain credit: {}",
            awaiting_credit
        );
    }
    if drained_pending_scan > 0 && !json_mode() {
        println!(
            "Deposit pools drained but not yet pruned (run `tzel-wallet sync`): {}",
            drained_pending_scan
        );
    }
}

/// Standalone preflight: confirm the wallet's network profile reaches a
/// node of a zone where TzEL is active. No wallet-state reads.
fn cmd_check_network(profile: &ZoneProfile) -> Result<(), String> {
    let zone = zone::zone_state(profile);
    let block = zone.head()?;
    let auth_domain = zone.auth_domain(block)?;
    user_out!(
        json: {
            "network" => &profile.network,
            "rpc_url" => &profile.rpc_url,
            "block" => block,
            "auth_domain" => short(&auth_domain),
        },
        human: "OK: wallet profile '{}' reaches a zone with TzEL active at {} (block {})",
        profile.network, profile.rpc_url, block
    );
    Ok(())
}

fn cmd_wallet_check(path: &str, profile: &ZoneProfile) -> Result<(), String> {
    let wallet = load_wallet(path)?;
    let zone = zone::zone_state(profile);
    let block = zone.head()?;
    let auth_domain = zone.auth_domain(block)?;
    let tree_size = zone.tree_size(block)?;
    let base_fee = zone.base_fee_per_gas()?;
    let offered_fee = zone::offered_fee(base_fee, profile.fee_margin_percent);
    // Pool balances are read at the same block as the tree.
    let balances = load_pool_balances(&zone, block, &wallet.pending_deposits)?;

    user_out!(json: { "wallet_file" => path }, human: "Wallet file: {}", path);
    user_out!(
        json: { "network" => &profile.network },
        human: "Network: {}", profile.network
    );
    user_out!(json: { "block" => block }, human: "Zone block: {}", block);
    user_out!(
        json: { "auth_domain" => short(&auth_domain) },
        human: "Auth domain: {}", short(&auth_domain)
    );
    user_out!(
        json: { "tree_size" => tree_size },
        human: "Tree size: {}", tree_size
    );
    user_out!(
        json: {
            "base_fee_per_gas_wei" => base_fee.to_string(),
            "offered_tx_fee_mutez" => offered_fee,
            "offered_tx_fee_tez" => mutez_to_tez_string(offered_fee),
        },
        human: "Burn fee offered by default: {} mutez ({} tez)",
        offered_fee, mutez_to_tez_string(offered_fee)
    );
    user_out!(
        json: {
            "local_notes" => wallet.notes.len(),
            "local_pending" => wallet.pending_spends.len(),
            "local_scanned" => wallet.scanned,
        },
        human: "Local wallet: notes={}, pending={}, scanned={}",
        wallet.notes.len(), wallet.pending_spends.len(), wallet.scanned
    );
    print_deposit_pool_summary(&wallet, &balances);
    user_out!(
        json: { "dal_publisher" => profile.dal.is_some() },
        human: "DAL publisher: {}",
        if profile.dal.is_some() { "configured" } else { "not configured (read-only)" }
    );
    user_out!(json: { "check_passed" => true }, human: "Check passed");
    Ok(())
}

/// How many commits we scan between checkpoints (incremental save_wallet +
/// cooperative-yield check).
///
/// 250 is the conservative end of the 250–500 range PR #24's body line 90
/// flagged as the post-#25 retune target ("Re-tune default K to 250–500
/// once the design doc's parallel-fetch patch (P2, see PR #25) lands; at
/// the post-P2 wallclock, K=50 means ~7 fsyncs/s sustained — non-trivial").
/// PR #25 lands the parallel-fetch + parallel-decrypt accelerations, which
/// raise per-commit throughput to the point where the per-checkpoint fsync
/// becomes a non-trivial share of wallclock at K=50; bumping to K=250
/// amortises the persist cost back down.
///
/// Properties at K=250:
///   * loss-on-interrupt is bounded to ~K commits, which the next sync
///     redoes cheaply via the cooperative-yield resume path;
///   * persist overhead drops ~5× vs K=50 (one atomic-rename + fsync per
///     250 commits instead of per 50);
///   * the per-checkpoint sentinel stat() is sub-ms either way.
///
/// Numbers above are estimates; the `services/scan-bench/` POC in tzel-infra
/// is meant to refine them against a live `octez-smart-rollup-node`. Until
/// that runs, this default is the runtime-tunable fallback exposed via
/// `tzel-wallet sync --checkpoint-every N`.
///
/// Don't drop below ~10 (overhead dominates) or push past ~500 (the
/// loss-on-interrupt becomes user-visible during a long initial sync).
const DEFAULT_CHECKPOINT_EVERY: usize = 250;

/// Test hook: invoked at every checkpoint just before the sentinel check.
/// Production callers leave it `None`. Used by the resume / sentinel tests
/// below to inject "create the sentinel between commit K and commit 2K"
/// without racing on a real fs touch.
#[cfg(test)]
static SYNC_CHECKPOINT_HOOK: std::sync::OnceLock<
    std::sync::Mutex<Option<Box<dyn Fn(&str, usize) + Send + 'static>>>,
> = std::sync::OnceLock::new();

#[cfg(test)]
fn set_sync_checkpoint_hook<F>(hook: F)
where
    F: Fn(&str, usize) + Send + 'static,
{
    let cell = SYNC_CHECKPOINT_HOOK.get_or_init(|| std::sync::Mutex::new(None));
    // Poison-tolerant: a previous test that panicked inside the hook
    // (e.g. the panic-mid-batch coverage test) leaves the Mutex in a
    // poisoned state. The protected data is just `Option<Box<dyn Fn>>`,
    // which is safe to overwrite — the panic didn't leave a half-set
    // value behind. `into_inner()` recovers the guard regardless.
    *cell.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(hook));
}

#[cfg(test)]
fn clear_sync_checkpoint_hook() {
    if let Some(cell) = SYNC_CHECKPOINT_HOOK.get() {
        *cell.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

fn fire_sync_checkpoint_hook(_path: &str, _scanned: usize) {
    #[cfg(test)]
    if let Some(cell) = SYNC_CHECKPOINT_HOOK.get() {
        if let Some(hook) = cell.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            hook(_path, _scanned);
        }
    }
}

/// Cooperative-yield sync. Scans `[w.scanned .. tree_size)` in batches of
/// `checkpoint_every` commits, persisting after each batch so a long initial
/// sync no longer holds the wallet lock for the full duration: any concurrent
/// caller that needs the lock for a slow op (shield / transfer / unshield /
/// withdraw) touches `<wallet>.yield`, and the sync exits cleanly at its
/// next checkpoint with `w.scanned` reflecting work already on disk. The
/// next sync resumes from there.
///
/// `checkpoint_every` is tunable via `tzel-wallet sync --checkpoint-every N`.
/// Default is `DEFAULT_CHECKPOINT_EVERY` (250). 0 is rejected (would loop
/// forever without progress).
///
/// Atomicity: every checkpoint goes through `save_wallet`, which writes to
/// a temp file, fsyncs, atomic-renames, then fsyncs the parent dir. A kill -9
/// between fsync and rename leaves the previous wallet.json intact — at most
/// one batch of scan work is lost, never corrupted.
fn cmd_sync(path: &str, profile: &ZoneProfile, checkpoint_every: usize) -> Result<(), String> {
    if checkpoint_every == 0 {
        return Err(
            "--checkpoint-every must be > 0 (0 would loop forever without progress)".to_string(),
        );
    }
    let mut w = load_wallet(path)?;
    let zone = zone::zone_state(profile);
    let diagnose = |e: String| {
        format!(
            "sync failed: {}. Run `tzel-wallet check` for a fuller diagnosis.",
            e
        )
    };

    // Pin one block: every batch reads it, so the zone's progress does not
    // race the cursor past the tree size we're scanning to. Nullifier and
    // pool-balance reads use this block too, so the finalize prune sees a
    // consistent view.
    let block = zone.head().map_err(diagnose)?;
    // Notes do not name their asset: the scan tries every registered one.
    set_known_assets(&zone.assets(block).map_err(diagnose)?);
    let tree_size: usize = zone
        .tree_size(block)
        .map_err(diagnose)?
        .try_into()
        .map_err(|_| "tree size does not fit in usize".to_string())?;

    if w.scanned > tree_size {
        return Err(format!(
            "wallet cursor {} is ahead of the zone's tree size {}",
            w.scanned, tree_size
        ));
    }

    let yield_path = wallet_yield_path(path);
    let mut total_found = 0usize;
    let mut seen_cms: Vec<F> = Vec::new();
    let mut yielded = false;

    while w.scanned < tree_size {
        // At most `checkpoint_every` notes per batch, then a checkpoint.
        let batch_feed = zone
            .notes_since(block, w.scanned, checkpoint_every)
            .map_err(diagnose)?;
        if batch_feed.next_cursor <= w.scanned {
            return Err(diagnose(format!(
                "the zone returned no note at index {}",
                w.scanned
            )));
        }
        total_found += apply_scan_feed_recover_batch(&mut w, &batch_feed, &mut seen_cms);
        save_wallet(path, &w)?;

        // Cooperative-yield sentinel check. Stat() is sub-ms; transient fs
        // errors ⇒ "not present" so we never spuriously exit on a flaky FS.
        fire_sync_checkpoint_hook(path, w.scanned);
        if yield_path.exists() {
            // Stale-PID recovery: if the sentinel content names a daemon
            // that no longer exists, the daemon crashed after touching
            // the sentinel but before rm-ing it. Without this, every
            // subsequent sync would exit at the first checkpoint
            // forever. Mirror the existing WalletLock stale-PID
            // discipline. On non-PID content (legacy daemons, tests
            // that write `b"yield"`) treat as live and yield —
            // forward-compat.
            if is_stale_yield_sentinel(&yield_path) {
                // Checked unlink: if removal keeps failing (read-only fs,
                // immutable bit, dir owner mismatch), the next loop
                // iteration would see the same stale sentinel, recover
                // again, fail again, and spin a "removed stale sentinel"
                // warning per remaining batch. Surface the failure once
                // and abort the scan with a clear error so the operator
                // can fix the FS state instead of grepping a log spam.
                // Capture the dead PID before unlinking so the warning
                // gives operators something to grep / correlate with
                // their daemon-restart logs. Best-effort: if the read
                // fails we still emit "(unknown)" — the "we recovered
                // from a crash" signal is what matters.
                let dead_pid = std::fs::read_to_string(&yield_path)
                    .ok()
                    .and_then(|s| s.lines().next().map(|l| l.trim().to_string()))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "unknown".into());
                if let Err(e) = std::fs::remove_file(&yield_path) {
                    return Err(format!(
                        "stale yield sentinel at {} (daemon PID {} gone) but \
                         could not be removed: {}. Fix fs permissions on the \
                         wallet directory and retry.",
                        yield_path.display(),
                        dead_pid,
                        e
                    ));
                }
                eprintln!(
                    "warning: removed stale yield sentinel at {} (daemon PID \
                     {} gone); continuing scan",
                    yield_path.display(),
                    dead_pid
                );
                continue;
            }
            yielded = true;
            break;
        }
    }

    // Final flush: even when we yielded, the prune is best-effort against
    // whatever we did scan — running it once at the end (rather than every
    // batch) keeps the overhead sub-1% on long initial syncs. If no batches
    // were processed at all because tree_size==w.scanned, this still produces
    // a coherent ScanSummary for the printed banner.
    //
    // The zone answers nullifier lookups one by one, so ask only about the
    // nullifiers of the wallet's notes and pending spends.
    let mut candidates: Vec<F> = w.notes.iter().map(note_nullifier).collect();
    candidates.extend(
        w.pending_spends
            .iter()
            .flat_map(|p| p.nullifiers.iter().copied()),
    );
    candidates.sort();
    candidates.dedup();
    let spent = zone.spent(block, &candidates).map_err(diagnose)?;
    let nullifiers: Vec<F> = candidates
        .into_iter()
        .zip(spent)
        .filter_map(|(nf, spent)| spent.then_some(nf))
        .collect();
    // Pool balances must read at the SAME pinned block as the note slice
    // and the nullifier set; otherwise an operation that drains a pool
    // between the note scan and the finalize would silently evict a
    // `pending_deposit` whose `shielded_cm` was never observed in this
    // run's `seen_cms`.
    let pool_balances = load_pool_balances(&zone, block, &w.pending_deposits).map_err(diagnose)?;
    let mut summary = apply_scan_feed_finalize(&mut w, &seen_cms, nullifiers, &pool_balances);
    summary.found = total_found;
    save_wallet(path, &w)?;

    let total_funded: u64 = summary
        .pool_balances
        .iter()
        .filter(|((asset, _), _)| *asset == ASSET_TEZ)
        .map(|(_, bal)| *bal)
        .sum();
    let mut pools_awaiting_credit = 0usize;
    let mut pools_drained_pending_scan = 0usize;
    for p in &w.pending_deposits {
        if summary
            .pool_balances
            .contains_key(&(p.asset_id, p.pubkey_hash))
        {
            continue;
        }
        if p.shielded_cm.is_some() {
            pools_drained_pending_scan += 1;
        } else {
            pools_awaiting_credit += 1;
        }
    }
    println!(
        "Synced: {} new notes, {} spent removed, {} pending confirmed, {} drained-pool entries pruned, private_available={}, pool_funded_total={}, pools_awaiting_credit={}, pools_drained_pending_scan={}{}",
        summary.found,
        summary.spent,
        summary.confirmed_pending,
        summary.pruned_drained_pools,
        w.tez_available_balance(),
        total_funded,
        pools_awaiting_credit,
        pools_drained_pending_scan,
        if yielded {
            " (yielded mid-scan; rerun sync to finish)"
        } else {
            ""
        },
    );
    Ok(())
}

fn cmd_sync_watch(
    path: &str,
    profile: &ZoneProfile,
    interval_secs: u64,
    checkpoint_every: usize,
) -> Result<(), String> {
    let interval = std::time::Duration::from_secs(interval_secs.max(1));
    // Upstream patch ①: this is a loop; emit the banner on stderr when
    // --json is set so automation callers see only per-iteration output.
    if json_mode() {
        eprintln!(
            "Watching the zone every {}s. Press Ctrl-C to stop.",
            interval.as_secs()
        );
    } else {
        println!(
            "Watching the zone every {}s. Press Ctrl-C to stop.",
            interval.as_secs()
        );
    }
    loop {
        cmd_sync(path, profile, checkpoint_every)?;
        std::thread::sleep(interval);
    }
}

/// Pick a `PendingDeposit` matching both `asset_id` AND `pubkey_hash`.
/// After `cmd_recover_deposits` can produce multiple PendingDeposits
/// with the same pubkey_hash (one per asset the user deposited into
/// the same auth tree); without filtering by asset_id the wallet
/// would silently pick the first one — fine today because the
/// returned fields (blind, address_index, auth_domain) are asset-
/// independent, but a future field that becomes asset-dependent
/// would silently regress. Filtering by `(asset_id, pubkey_hash)`
/// closes that door and improves error diagnostics.
fn select_pending_deposit_by_asset_and_pubkey_hash<'a>(
    wallet: &'a WalletFile,
    asset_id: &F,
    pubkey_hash: &F,
) -> Result<&'a PendingDeposit, String> {
    wallet
        .pending_deposits
        .iter()
        .find(|p| &p.asset_id == asset_id && &p.pubkey_hash == pubkey_hash)
        .ok_or_else(|| {
            format!(
                "deposit pool (asset_id {}, pubkey_hash {}) is not tracked by this wallet",
                hex::encode(asset_id),
                hex::encode(pubkey_hash),
            )
        })
}

/// Derive a deterministic blinding factor for a fresh deposit pool.
/// The blind is `H("tzel-deposit-blind", master_sk, address_index,
/// deposit_nonce)`, so the *blind itself* is recoverable from the
/// seed alone — but the `(address_index, deposit_nonce)` pairs that
/// were actually used live in the wallet's local `pending_deposits`
/// state plus its `deposit_nonce` counter, neither of which is on
/// chain. A wallet that loses its local file therefore cannot
/// discover its pools without a bounded brute-force scan over
/// candidate `(i, j)` pairs followed by per-candidate balance probes
/// (`cmd_recover_deposits` implements that scan). Do not assume
/// seed-only recovery is automatic.
fn derive_deposit_blind(master_sk: &F, address_index: u32, deposit_nonce: u64) -> F {
    let mut payload = b"tzel-deposit-blind".to_vec();
    payload.extend_from_slice(master_sk);
    payload.extend_from_slice(&address_index.to_le_bytes());
    payload.extend_from_slice(&deposit_nonce.to_le_bytes());
    hash(&payload)
}

/// Deposit: derives a fresh deposit-pool `pubkey_hash` from the wallet's
/// auth tree and a deterministic blind, saves the pending pool, and prints
/// the EVM gateway call that credits `amount` mutez to it. Multiple
/// deposits to the same pool aggregate as top-ups. The actual `(v, fee,
/// producer_fee, recipient)` is chosen at shield time.
///
/// The wallet holds no public-account key: the caller signs and sends the
/// printed transaction (e.g. with `cast send` or a browser wallet).
fn cmd_deposit(path: &str, profile: &ZoneProfile, amount: u64) -> Result<(), String> {
    if amount == 0 {
        return Err("deposit amount must be greater than zero".into());
    }
    let zone = zone::zone_state(profile);
    let block = zone.head()?;
    let auth_domain = zone.auth_domain(block)?;

    let mut wallet = load_wallet(path)?;
    let master_sk = wallet.master_sk;

    // Allocate a fresh address so each deposit has its own pubkey_hash and
    // pools don't aggregate by accident.
    let (address_state, recipient_address) = wallet.next_address()?;
    let address_index = address_state.index;
    save_wallet(path, &wallet)?;

    // Deterministic blind: address index plus the wallet's running deposit
    // nonce. Stored locally so we can re-derive pubkey_hash on demand.
    let deposit_nonce = wallet.deposit_nonce;
    wallet.deposit_nonce = deposit_nonce
        .checked_add(1)
        .ok_or_else(|| "deposit nonce overflow".to_string())?;
    let blind = derive_deposit_blind(&master_sk, address_index, deposit_nonce);
    let pubkey_hash = deposit_pubkey_hash(
        &auth_domain,
        &recipient_address.auth_root,
        &recipient_address.auth_pub_seed,
        &blind,
    );

    // Persist the pool entry before anyone sends the deposit: only the
    // wallet that knows the blind can recompute pubkey_hash and shield.
    wallet.pending_deposits.push(PendingDeposit {
        asset_id: ASSET_TEZ,
        pubkey_hash,
        blind,
        address_index,
        auth_domain,
        amount,
        operation_hash: None,
        shielded_cm: None,
    });
    save_wallet(path, &wallet)?;

    let call = zone::deposit_call(&pubkey_hash, amount);
    let cast = call.cast_command(&profile.rpc_url);
    let pubkey_hash_hex_str = pubkey_hash_hex(&pubkey_hash);
    user_out!(
        json: {
            "to" => &call.to,
            "signature" => &call.signature,
            "args" => &call.args,
            "value_wei" => &call.value_wei,
            "cast_command" => &cast,
            "pubkey_hash" => &pubkey_hash_hex_str,
            "asset_id" => hex::encode(ASSET_TEZ),
            "amount" => amount,
            "pending_saved" => true,
        },
        human: "Prepared deposit of {} mutez into pool {} (not sent)",
        amount, pubkey_hash_hex_str
    );
    if !json_mode() {
        println!("Send this EVM transaction from a funded account of the zone:");
        println!("  {}", cast);
        println!(
            "Then run `tzel-wallet shield --pubkey-hash {}` once it is applied.",
            pubkey_hash_hex_str
        );
    }
    Ok(())
}

/// Reconstruct `PendingDeposit` entries after wallet-file loss using
/// only the seed already in the wallet. The deterministic blind
/// derivation `H("tzel-deposit-blind", master_sk, address_index,
/// deposit_nonce)` lets us recompute every pubkey_hash the wallet
/// could ever have created; we just have to brute-force the
/// `(i, j)` grid up to user-supplied bounds and ask the kernel
/// which pubkey_hashes have a non-zero balance.
///
/// Each iteration of `i` requires a full LMS auth-tree rebuild
/// (~tens of seconds on a modern CPU), so default bounds are
/// deliberately small. Bumping them is cheap if the user knows they
/// went deeper.
///
/// Drained pools are NOT recovered: the kernel writes empty bytes
/// after a full drain (best-effort delete) and the wallet treats
/// that as absent. That's fine — funds in a drained pool are
/// already in the recipient note, recoverable through `sync` via
/// the FrodoKEM detection key. Only currently-funded pools matter
/// here.
fn cmd_recover_deposits(
    path: &str,
    profile: &ZoneProfile,
    max_address_index: u32,
    max_deposit_nonce: u64,
) -> Result<(), String> {
    let mut wallet = load_wallet(path)?;
    let master_sk = wallet.master_sk;
    let zone = zone::zone_state(profile);
    let block = zone.head()?;
    let auth_domain = zone.auth_domain(block)?;

    // Materialize addresses 0..=max_address_index. `materialize_addresses`
    // derives any addresses below `addr_counter` that aren't already in
    // `addresses`; setting `addr_counter` first guarantees the loop
    // covers the whole range we're about to scan.
    let target_count = max_address_index
        .checked_add(1)
        .ok_or_else(|| "max_address_index overflow".to_string())?;
    if wallet.addr_counter < target_count {
        wallet.addr_counter = target_count;
    }
    let needs_derivation = (wallet.addresses.len() as u32) < target_count;
    if needs_derivation {
        eprintln!(
            "Materializing addresses {}..{} (full LMS rebuild per address — slow)",
            wallet.addresses.len(),
            target_count,
        );
    }
    wallet.materialize_addresses()?;
    save_wallet(path, &wallet)?;

    let known_pools: std::collections::HashSet<(F, F)> = wallet
        .pending_deposits
        .iter()
        .map(|p| (p.asset_id, p.pubkey_hash))
        .collect();

    // Recovery scans every registered asset's pool keyed by every
    // candidate pubkey_hash: ASSET_TEZ first, then the zone's registered
    // assets. derive_deposit_blind doesn't depend on asset_id, so each
    // candidate pubkey_hash is probed against every asset.
    let mut scan_assets: Vec<F> = vec![ASSET_TEZ];
    scan_assets.extend(zone.assets(block)?.into_iter().filter(|a| *a != ASSET_TEZ));

    let mut recovered = 0usize;
    let mut max_nonce_seen: Option<u64> = None;

    for i in 0..target_count {
        let addr = wallet.addresses[i as usize].clone();
        eprintln!(
            "Scanning address_index={} auth_root={} for deposit_nonce 0..={}",
            i,
            short(&addr.auth_root),
            max_deposit_nonce,
        );
        for j in 0..=max_deposit_nonce {
            let blind = derive_deposit_blind(&master_sk, i, j);
            let pubkey_hash =
                deposit_pubkey_hash(&auth_domain, &addr.auth_root, &addr.auth_pub_seed, &blind);
            for asset_id in &scan_assets {
                if known_pools.contains(&(*asset_id, pubkey_hash)) {
                    continue;
                }
                let balance = zone.pool_balance(block, asset_id, &pubkey_hash)?;
                let Some(amount) = balance else { continue };
                if amount == 0 {
                    continue;
                }
                let asset_label = if *asset_id == ASSET_TEZ {
                    "tez".to_string()
                } else {
                    short(asset_id)
                };
                eprintln!(
                    "  recovered: address_index={} deposit_nonce={} asset={} balance={} pubkey_hash={}",
                    i,
                    j,
                    asset_label,
                    amount,
                    pubkey_hash_hex(&pubkey_hash),
                );
                wallet.pending_deposits.push(PendingDeposit {
                    asset_id: *asset_id,
                    pubkey_hash,
                    blind,
                    address_index: i,
                    auth_domain,
                    amount,
                    operation_hash: None,
                    shielded_cm: None,
                });
                max_nonce_seen = Some(match max_nonce_seen {
                    Some(prev) => prev.max(j),
                    None => j,
                });
                recovered += 1;
            }
        }
    }

    // Bump deposit_nonce so a subsequent `tzel-wallet deposit` doesn't
    // re-derive a blind that already collides with a recovered pool.
    if let Some(max_j) = max_nonce_seen {
        let target_nonce = max_j
            .checked_add(1)
            .ok_or_else(|| "deposit_nonce overflow".to_string())?;
        if wallet.deposit_nonce < target_nonce {
            wallet.deposit_nonce = target_nonce;
        }
    }
    save_wallet(path, &wallet)?;

    println!("Recovered {} deposit pool(s)", recovered);
    println!("addr_counter now {}", wallet.addr_counter);
    println!("deposit_nonce now {}", wallet.deposit_nonce);
    if recovered == 0 {
        println!(
            "No funded pools found in the scan window. Bump --max-address-index or \
             --max-deposit-nonce if you suspect deposits beyond these bounds."
        );
    }
    Ok(())
}

fn cmd_transfer(
    path: &str,
    ledger: &str,
    to_path: &str,
    amount: u64,
    fee: Option<u64>,
    dal_fee: u64,
    dal_fee_address_path: &str,
    memo: Option<String>,
    pc: &ProveConfig,
) -> Result<(), String> {
    let cfg: ConfigResp = get_json(&format!("{}/config", ledger))?;
    let fee = resolve_requested_tx_fee(fee, cfg.required_tx_fee)?;
    ensure_positive_dal_fee(dal_fee)?;
    let mut w = load_wallet(path)?;
    let outgoing_seed = w.account().outgoing_seed;
    let recipient = load_address(to_path)?;
    let producer_address = load_address(dal_fee_address_path)?;

    // Get current root
    let tree_info: TreeInfoResp = get_json(&format!("{}/tree", ledger))?;
    let root = tree_info.root;

    if pc.skip_proof {
        let prepared = prepare_transfer_skip_proof(
            &mut w,
            root,
            &recipient,
            amount,
            fee,
            dal_fee,
            &producer_address,
            memo.as_deref(),
        )?;
        save_wallet(path, &w)?;
        let resp: TransferResp = post_json(&format!("{}/transfer", ledger), &prepared.req)?;
        finalize_successful_spend(path, &mut w, &prepared.selected)?;
        println!(
            "Transferred {} to recipient, fee={}, dal fee={}, change={} (idx={},{},{})",
            amount, fee, dal_fee, prepared.change, resp.index_1, resp.index_2, resp.index_3
        );
        println!("Run 'scan' to pick up change note.");
        return Ok(());
    }

    // Select notes
    let total_spend = amount
        .checked_add(fee)
        .and_then(|value| value.checked_add(dal_fee))
        .ok_or_else(|| "transfer total spend overflow".to_string())?;
    let selected = w.select_notes(total_spend)?;
    let sum_in: u128 = selected.iter().map(|&i| w.notes[i].v as u128).sum();
    let change = (sum_in - amount as u128 - fee as u128 - dal_fee as u128) as u64;

    // Compute nullifiers
    let nullifiers: Vec<F> = selected
        .iter()
        .map(|&i| {
            let n = &w.notes[i];
            nullifier(&n.nk_spend, &n.cm, n.index as u64)
        })
        .collect();

    let note_1 = build_output_note_with_outgoing(
        &recipient,
        amount,
        memo.as_deref().map(str::as_bytes),
        &outgoing_seed,
        OutgoingNoteRole::TransferRecipient,
    )?;

    // Build output 2: change to self (per-address KEM keys)
    let (change_state, _change_addr) = w.next_address()?;
    let (ek_v_c, _, ek_d_c, _) = w.kem_keys(change_state.index);
    let change_address = change_state.payment_address(&ek_v_c, &ek_d_c);
    let note_2 = build_output_note_with_outgoing(
        &change_address,
        change,
        None,
        &outgoing_seed,
        OutgoingNoteRole::TransferChange,
    )?;
    // Phase C: cm_3 = zero-value tez change_2 placeholder (wallet keeps
    // the slot for future non-tez transfers that need tez change paid
    // alongside a primary asset change).
    let note_3 = build_output_note_with_outgoing(
        &change_address,
        0,
        None,
        &outgoing_seed,
        OutgoingNoteRole::TransferChange,
    )?;
    let note_4 = build_output_note_with_outgoing(
        &producer_address,
        dal_fee,
        Some(b"dal"),
        &outgoing_seed,
        OutgoingNoteRole::ProducerFee,
    )?;

    let proof = if !pc.skip_proof {
        let auth_domain = cfg.auth_domain;

        // Build witness for run_transfer with LM-OTS w=4 inside the STARK.
        // Phase B/C layout adds per-input asset tags and a 4th output
        // block (change_2 placeholder) + primary_non_tez_asset.
        let n = selected.len();
        let mut args: Vec<String> = vec![];
        let mut cm_paths: Vec<Vec<F>> = vec![];
        let mut auth_paths: Vec<Vec<F>> = vec![];
        let mut auth_sigs: Vec<Vec<F>> = vec![];

        // Compute sighash matching the Cairo circuit's computation
        let nfs_for_sh: Vec<F> = selected
            .iter()
            .map(|&i| {
                let n = &w.notes[i];
                nullifier(&n.nk_spend, &n.cm, n.index as u64)
            })
            .collect();
        let sighash = transfer_sighash(
            &auth_domain,
            &root,
            &nfs_for_sh,
            fee,
            &note_1.cm,
            &note_2.cm,
            &note_3.cm,
            &note_4.cm,
            &note_1.mh,
            &note_2.mh,
            &note_3.mh,
            &note_4.mh,
        );

        let mut ots_key_indices: Vec<u32> = vec![];
        let mut auth_pub_seeds: Vec<F> = vec![];
        // Clone note data to avoid borrow conflict with next_ots_key
        let selected_notes: Vec<(usize, u32, F)> = selected
            .iter()
            .map(|&i| {
                (
                    w.notes[i].index,
                    w.notes[i].addr_index,
                    w.notes[i].auth_root,
                )
            })
            .collect();
        for &(tree_idx, addr_idx, stored_auth_root) in &selected_notes {
            let path_resp: MerklePathResp =
                get_json(&format!("{}/tree/path/{}", ledger, tree_idx))?;
            ensure_path_matches_root(&path_resp.root, &root, tree_idx)?;
            cm_paths.push(path_resp.siblings);
            let ask_j = derive_ask(&w.account().ask_base, addr_idx);
            let (key_idx, auth_root, auth_pub_seed, path) = w.reserve_next_auth(addr_idx)?;
            if auth_root != stored_auth_root {
                return Err(format!(
                    "auth_root mismatch for note at tree index {}",
                    tree_idx
                ));
            }
            auth_paths.push(path);
            auth_pub_seeds.push(auth_pub_seed);
            let sig = auth_sign(&ask_j, key_idx, &sighash);
            auth_sigs.push(sig);
            ots_key_indices.push(key_idx);
        }

        // Phase C: per-input asset + 4 outputs × (8 fields + asset)
        // + primary_non_tez_asset. For pure-tez transfers (the v1 use
        // case) all asset tags are ASSET_TEZ and primary_non_tez_asset
        // is irrelevant (the constraint is vacuously satisfied).
        let total_fields = 4
            + 9 * n
            + n * DEPTH
            + n * AUTH_DEPTH
            + n * AUTH_SIG_FELTS
            + n          // per-input asset tags
            + 9 * 4      // 4 output blocks (cm + d_j + v + rseed + auth_root +
                          //  auth_pub_seed + nk_tag + mh + asset)
            + 1; // primary_non_tez_asset
        args.push(felt_u64_to_hex(total_fields as u64));
        args.push(felt_u64_to_hex(n as u64));
        args.push(felt_to_hex(&auth_domain));
        args.push(felt_to_hex(&root));
        args.push(felt_u64_to_hex(fee));

        // Per-input scalar fields (9 per input)
        for (idx, &si) in selected.iter().enumerate() {
            let note = &w.notes[si];
            let nf = nullifier(&note.nk_spend, &note.cm, note.index as u64);
            args.push(felt_to_hex(&nf));
            args.push(felt_to_hex(&note.nk_spend));
            args.push(felt_to_hex(&note.auth_root));
            args.push(felt_to_hex(&auth_pub_seeds[idx]));
            args.push(felt_u64_to_hex(ots_key_indices[idx] as u64));
            args.push(felt_to_hex(&note.d_j));
            args.push(felt_u64_to_hex(note.v));
            args.push(felt_to_hex(&note.rseed));
            args.push(felt_u64_to_hex(note.index as u64));
        }

        for path in &cm_paths {
            for sib in path {
                args.push(felt_to_hex(sib));
            }
        }
        for path in &auth_paths {
            for sib in path {
                args.push(felt_to_hex(sib));
            }
        }
        for sig in &auth_sigs {
            for s in sig {
                args.push(felt_to_hex(s));
            }
        }

        // Phase B: per-input asset tags (pure-tez transfer).
        for _ in 0..n {
            args.push(felt_to_hex(&ASSET_TEZ));
        }

        // Output 1: recipient
        args.push(felt_to_hex(&note_1.cm));
        args.push(felt_to_hex(&recipient.d_j));
        args.push(felt_u64_to_hex(amount));
        args.push(felt_to_hex(&note_1.rseed));
        args.push(felt_to_hex(&recipient.auth_root));
        args.push(felt_to_hex(&recipient.auth_pub_seed));
        args.push(felt_to_hex(&recipient.nk_tag));
        args.push(felt_to_hex(&note_1.mh));
        args.push(felt_to_hex(&ASSET_TEZ));

        // Output 2: change_1
        args.push(felt_to_hex(&note_2.cm));
        args.push(felt_to_hex(&change_state.d_j));
        args.push(felt_u64_to_hex(change));
        args.push(felt_to_hex(&note_2.rseed));
        args.push(felt_to_hex(&change_state.auth_root));
        args.push(felt_to_hex(&change_state.auth_pub_seed));
        args.push(felt_to_hex(&change_state.nk_tag));
        args.push(felt_to_hex(&note_2.mh));
        args.push(felt_to_hex(&ASSET_TEZ));

        // Output 3: change_2 (zero-value tez placeholder).
        args.push(felt_to_hex(&note_3.cm));
        args.push(felt_to_hex(&change_state.d_j));
        args.push(felt_u64_to_hex(0));
        args.push(felt_to_hex(&note_3.rseed));
        args.push(felt_to_hex(&change_state.auth_root));
        args.push(felt_to_hex(&change_state.auth_pub_seed));
        args.push(felt_to_hex(&change_state.nk_tag));
        args.push(felt_to_hex(&note_3.mh));
        args.push(felt_to_hex(&ASSET_TEZ));

        // Output 4: producer fee
        args.push(felt_to_hex(&note_4.cm));
        args.push(felt_to_hex(&producer_address.d_j));
        args.push(felt_u64_to_hex(dal_fee));
        args.push(felt_to_hex(&note_4.rseed));
        args.push(felt_to_hex(&producer_address.auth_root));
        args.push(felt_to_hex(&producer_address.auth_pub_seed));
        args.push(felt_to_hex(&producer_address.nk_tag));
        args.push(felt_to_hex(&note_4.mh));
        args.push(felt_to_hex(&ASSET_TEZ));

        // primary_non_tez_asset (unused in pure-tez transfers)
        args.push(felt_to_hex(&ASSET_TEZ));

        // Persist consumed LM-OTS leaf reservations before handing witness material
        // to the prover. If proving fails, the keys stay burned instead of being
        // silently reused on retry.
        persist_wallet_and_make_proof(path, &w, pc, "run_transfer", &args)?
    } else {
        Proof::TrustMeBro
    };

    // Save wallet BEFORE submitting — persists consumed LM-OTS key indices.
    // If submission fails, the key is "burned" but never reused. Safe for one-time sigs.
    save_wallet(path, &w)?;

    let req = TransferReq {
        root,
        nullifiers,
        fee,
        cm_1: note_1.cm,
        cm_2: note_2.cm,
        cm_3: note_3.cm,
        cm_4: note_4.cm,
        enc_1: note_1.enc,
        enc_2: note_2.enc,
        enc_3: note_3.enc,
        enc_4: note_4.enc,
        proof,
    };
    let resp: TransferResp = post_json(&format!("{}/transfer", ledger), &req)?;

    finalize_successful_spend(path, &mut w, &selected)?;

    println!(
        "Transferred {} to recipient, fee={}, dal fee={}, change={} (idx={},{},{},{})",
        amount, fee, dal_fee, change, resp.index_1, resp.index_2, resp.index_3, resp.index_4,
    );
    println!("Run 'scan' to pick up change note.");
    Ok(())
}

fn cmd_unshield(
    path: &str,
    ledger: &str,
    amount: u64,
    fee: Option<u64>,
    dal_fee: u64,
    dal_fee_address_path: &str,
    recipient: &str,
    pc: &ProveConfig,
) -> Result<(), String> {
    if amount == 0 {
        return Err("unshield requires non-zero amount (v_pub > 0)".into());
    }
    let recipient = validate_l1_withdrawal_recipient(recipient)?;
    let cfg: ConfigResp = get_json(&format!("{}/config", ledger))?;
    let fee = resolve_requested_tx_fee(fee, cfg.required_tx_fee)?;
    ensure_positive_dal_fee(dal_fee)?;
    let mut w = load_wallet(path)?;
    let outgoing_seed = w.account().outgoing_seed;
    let producer_address = load_address(dal_fee_address_path)?;

    let tree_info: TreeInfoResp = get_json(&format!("{}/tree", ledger))?;
    let root = tree_info.root;

    if pc.skip_proof {
        let prepared = prepare_unshield_skip_proof(
            &mut w,
            root,
            amount,
            fee,
            dal_fee,
            &producer_address,
            &recipient,
        )?;
        save_wallet(path, &w)?;
        let resp: UnshieldResp = post_json(&format!("{}/unshield", ledger), &prepared.req)?;
        finalize_successful_spend(path, &mut w, &prepared.selected)?;
        println!(
            "Unshielded {} to {}, fee={}, dal fee={}, change={} (change_idx={:?}, producer_idx={})",
            amount,
            recipient,
            fee,
            dal_fee,
            prepared.change,
            resp.change_index,
            resp.producer_index
        );
        if prepared.change > 0 {
            println!("Run 'scan' to pick up change note.");
        }
        return Ok(());
    }

    let total_spend = amount
        .checked_add(fee)
        .and_then(|value| value.checked_add(dal_fee))
        .ok_or_else(|| "unshield total spend overflow".to_string())?;
    let selected = w.select_notes(total_spend)?;
    let sum_in: u128 = selected.iter().map(|&i| w.notes[i].v as u128).sum();
    let change = (sum_in - amount as u128 - fee as u128 - dal_fee as u128) as u64;

    let nullifiers: Vec<F> = selected
        .iter()
        .map(|&i| {
            let n = &w.notes[i];
            nullifier(&n.nk_spend, &n.cm, n.index as u64)
        })
        .collect();

    let (cm_change, enc_change, change_data) = if change > 0 {
        let (change_state, _change_addr) = w.next_address()?;
        let (ek_v_c, _, ek_d_c, _) = w.kem_keys(change_state.index);
        let change_address = change_state.payment_address(&ek_v_c, &ek_d_c);
        let note = build_output_note_with_outgoing(
            &change_address,
            change,
            None,
            &outgoing_seed,
            OutgoingNoteRole::UnshieldChange,
        )?;
        let cd = ChangeData {
            d_j: change_state.d_j,
            rseed: note.rseed,
            auth_root: change_state.auth_root,
            auth_pub_seed: change_state.auth_pub_seed,
            nk_tag: change_state.nk_tag,
            mh: note.mh,
        };
        (note.cm, Some(note.enc), Some(cd))
    } else {
        (ZERO, None, None)
    };
    let producer_note = build_output_note_with_outgoing(
        &producer_address,
        dal_fee,
        Some(b"dal"),
        &outgoing_seed,
        OutgoingNoteRole::ProducerFee,
    )?;

    let proof = if !pc.skip_proof {
        let auth_domain = cfg.auth_domain;

        let n = selected.len();
        let mut args: Vec<String> = vec![];
        let mut cm_paths: Vec<Vec<F>> = vec![];
        let mut auth_paths: Vec<Vec<F>> = vec![];
        let mut auth_sigs: Vec<Vec<F>> = vec![];
        let mut auth_pub_seeds: Vec<F> = vec![];

        let has_change_val: u64 = if change > 0 { 1 } else { 0 };
        let recipient_f = hash(recipient.as_bytes());
        let mh_change_f = change_data.as_ref().map(|cd| cd.mh).unwrap_or(ZERO);

        // Compute sighash matching Cairo circuit
        let nfs_for_sh: Vec<F> = selected
            .iter()
            .map(|&i| {
                let n = &w.notes[i];
                nullifier(&n.nk_spend, &n.cm, n.index as u64)
            })
            .collect();
        let sighash = unshield_sighash(
            &auth_domain,
            &root,
            &nfs_for_sh,
            amount,
            &ASSET_TEZ,
            fee,
            &recipient_f,
            &cm_change,
            &mh_change_f,
            &ZERO,
            &ZERO,
            &producer_note.cm,
            &producer_note.mh,
        );

        let mut ots_key_indices: Vec<u32> = vec![];
        let selected_notes: Vec<(usize, u32, F)> = selected
            .iter()
            .map(|&i| {
                (
                    w.notes[i].index,
                    w.notes[i].addr_index,
                    w.notes[i].auth_root,
                )
            })
            .collect();
        for &(tree_idx, addr_idx, stored_auth_root) in &selected_notes {
            let path_resp: MerklePathResp =
                get_json(&format!("{}/tree/path/{}", ledger, tree_idx))?;
            ensure_path_matches_root(&path_resp.root, &root, tree_idx)?;
            cm_paths.push(path_resp.siblings);
            let ask_j = derive_ask(&w.account().ask_base, addr_idx);
            let (key_idx, auth_root, auth_pub_seed, path) = w.reserve_next_auth(addr_idx)?;
            if auth_root != stored_auth_root {
                return Err(format!(
                    "auth_root mismatch for note at tree index {}",
                    tree_idx
                ));
            }
            auth_paths.push(path);
            auth_pub_seeds.push(auth_pub_seed);
            let sig = auth_sign(&ask_j, key_idx, &sighash);
            auth_sigs.push(sig);
            ots_key_indices.push(key_idx);
        }

        // Phase B+C unshield layout:
        //   N input asset tags + change_1 block (8+1) + change_2 block
        //   (8+1) + fee block (7+1) + asset_pub + primary_non_tez_asset
        //   = N + 9 + 9 + 8 + 1 + 1 = N + 28 (was 15 pre-Phase-B).
        let total = 6 + 9 * n + n * DEPTH + n * AUTH_DEPTH + n * AUTH_SIG_FELTS + n + 28;
        args.push(felt_u64_to_hex(total as u64));
        args.push(felt_u64_to_hex(n as u64));
        args.push(felt_to_hex(&auth_domain));
        args.push(felt_to_hex(&root));
        args.push(felt_u64_to_hex(amount));
        args.push(felt_u64_to_hex(fee));
        args.push(felt_to_hex(&recipient_f));

        for (idx, &si) in selected.iter().enumerate() {
            let note = &w.notes[si];
            let nf = nullifier(&note.nk_spend, &note.cm, note.index as u64);
            args.push(felt_to_hex(&nf));
            args.push(felt_to_hex(&note.nk_spend));
            args.push(felt_to_hex(&note.auth_root));
            args.push(felt_to_hex(&auth_pub_seeds[idx]));
            args.push(felt_u64_to_hex(ots_key_indices[idx] as u64));
            args.push(felt_to_hex(&note.d_j));
            args.push(felt_u64_to_hex(note.v));
            args.push(felt_to_hex(&note.rseed));
            args.push(felt_u64_to_hex(note.index as u64));
        }

        for path in &cm_paths {
            for sib in path {
                args.push(felt_to_hex(sib));
            }
        }
        for path in &auth_paths {
            for sib in path {
                args.push(felt_to_hex(sib));
            }
        }
        for sig in &auth_sigs {
            for s in sig {
                args.push(felt_to_hex(s));
            }
        }

        // Phase B: per-input asset tags.
        for _ in 0..n {
            args.push(felt_to_hex(&ASSET_TEZ));
        }

        // Change_1 block + asset_change.
        args.push(felt_u64_to_hex(has_change_val));
        if let Some(cd) = &change_data {
            args.push(felt_to_hex(&cd.d_j));
            args.push(felt_u64_to_hex(change));
            args.push(felt_to_hex(&cd.rseed));
            args.push(felt_to_hex(&cd.auth_root));
            args.push(felt_to_hex(&cd.auth_pub_seed));
            args.push(felt_to_hex(&cd.nk_tag));
            args.push(felt_to_hex(&cd.mh));
        } else {
            for _ in 0..7 {
                args.push("0x0".to_string());
            }
        }
        args.push(felt_to_hex(&ASSET_TEZ));

        // Change_2 block (all zero — no second change in v1 wallet) +
        // asset_change_2 (zero satisfies the in-set check since ASSET_TEZ = 0).
        for _ in 0..9 {
            args.push("0x0".to_string());
        }

        args.push(felt_to_hex(&producer_address.d_j));
        args.push(felt_u64_to_hex(dal_fee));
        args.push(felt_to_hex(&producer_note.rseed));
        args.push(felt_to_hex(&producer_address.auth_root));
        args.push(felt_to_hex(&producer_address.auth_pub_seed));
        args.push(felt_to_hex(&producer_address.nk_tag));
        args.push(felt_to_hex(&producer_note.mh));
        args.push(felt_to_hex(&ASSET_TEZ));

        args.push(felt_to_hex(&ASSET_TEZ));
        args.push(felt_to_hex(&ASSET_TEZ));

        // Persist consumed LM-OTS leaf reservations before handing witness material
        // to the prover. If proving fails, the keys stay burned instead of being
        // silently reused on retry.
        persist_wallet_and_make_proof(path, &w, pc, "run_unshield", &args)?
    } else {
        Proof::TrustMeBro
    };

    // Save wallet BEFORE submitting — persists consumed LM-OTS key indices.
    save_wallet(path, &w)?;

    let req = UnshieldReq {
        root,
        nullifiers,
        v_pub: amount,
        fee,
        recipient: recipient.clone(),
        cm_change,
        enc_change,
        cm_change_2: ZERO,
        enc_change_2: None,
        cm_fee: producer_note.cm,
        enc_fee: producer_note.enc,
        proof,
    };
    let resp: UnshieldResp = post_json(&format!("{}/unshield", ledger), &req)?;

    finalize_successful_spend(path, &mut w, &selected)?;

    println!(
        "Unshielded {} to {}, fee={}, dal fee={}, change={} (change_idx={:?}, producer_idx={})",
        amount, recipient, fee, dal_fee, change, resp.change_index, resp.producer_index
    );
    if change > 0 {
        println!("Run 'scan' to pick up change note.");
    }
    Ok(())
}

/// Drain a deposit pool into a freshly-minted shielded note owned by the
/// pool's auth tree. The shield circuit verifies an in-circuit LM-OTS
/// signature under that same auth tree, binding the request payload (v,
/// fee, producer_fee, output commitments) so a delegated prover holding
/// the witness still cannot redirect funds. Each shield consumes one
/// LM-OTS key from the pool-owning address's auth tree (mirroring transfer
/// / unshield).
/// Publish an operation's payload on the DAL and submit the operation to
/// the sequencer.
fn submit_to_zone(
    profile: &ZoneProfile,
    op: &zone::wire::Operation,
    payload: &zone::wire::Payload,
) -> Result<ZoneSubmission, String> {
    let publisher = dal_publisher(profile)?;
    let node = zone::EvmNode::new(profile);
    phase_event!("submitting", {
        "rpc_url": &profile.rpc_url,
        "kind": op.kind(),
        "payload_bytes": payload.encode().len() as u64,
    });
    let submission = zone::submit_operation(
        op,
        payload,
        &publisher,
        &node,
        &zone::RetryPolicy::default(),
    )?;
    phase_event!("submitted", {
        "tx_hash": &submission.tx_hash,
        "payload_hash": &submission.payload_hash,
        "segments": serde_json::to_value(&submission.segments).unwrap_or(serde_json::Value::Null),
    });
    Ok(submission)
}

/// The burned fee of a new operation. The fee is a public output of the
/// proof, fixed before the payload's size is known, so it covers the
/// largest payload and the most inputs: by default the current required
/// fee for those, with the profile's margin. A requested fee must at least
/// cover that worst case at the current base fee.
fn zone_tx_fee(
    zone: &impl zone::ZoneState,
    profile: &ZoneProfile,
    requested: Option<u64>,
) -> Result<u64, String> {
    let base_fee = zone.base_fee_per_gas()?;
    match requested {
        Some(fee) => {
            let worst = zone::required_fee(
                base_fee,
                zone::wire::MAX_INPUTS,
                zone::wire::MAX_PAYLOAD_BYTES,
            );
            ensure_required_tx_fee(fee, worst)?;
            Ok(fee)
        }
        None => Ok(zone::offered_fee(base_fee, profile.fee_margin_percent)),
    }
}

/// Balances of the wallet's deposit pools, keyed by `(asset_id,
/// pubkey_hash)`; empty pools are absent.
fn load_pool_balances(
    zone: &impl zone::ZoneState,
    block: u64,
    pending: &[PendingDeposit],
) -> Result<std::collections::HashMap<(F, F), u64>, String> {
    let mut map = std::collections::HashMap::new();
    for p in pending {
        let key = (p.asset_id, p.pubkey_hash);
        if map.contains_key(&key) {
            continue;
        }
        if let Some(balance) = zone.pool_balance(block, &p.asset_id, &p.pubkey_hash)? {
            map.insert(key, balance);
        }
    }
    Ok(map)
}

fn print_zone_submission(submission: &ZoneSubmission) {
    let hint = "Run `tzel-wallet sync` once the zone has applied the operation.";
    if json_mode() {
        user_json_put(
            "operation_hash",
            serde_json::Value::String(submission.tx_hash.clone()),
        );
        user_json_put(
            "payload_hash",
            serde_json::Value::String(submission.payload_hash.clone()),
        );
        user_json_put(
            "dal_segments",
            serde_json::to_value(&submission.segments).unwrap_or(serde_json::Value::Null),
        );
        user_json_put("sync_hint", serde_json::Value::String(hint.to_string()));
        eprintln!("Operation hash: {}", submission.tx_hash);
        eprintln!("{}", hint);
    } else {
        println!("Operation hash: {}", submission.tx_hash);
        println!("{}", hint);
    }
}

fn cmd_shield(
    path: &str,
    profile: &ZoneProfile,
    pubkey_hash_arg: &str,
    amount_arg: Option<u64>,
    asset_id: F,
    pc: &ProveConfig,
) -> Result<(), String> {
    // Upstream patch ④: phase event — entered the shield path, deposit
    // selection / witness build is about to start.
    phase_event!("op_started", {
        "kind": "shield",
        "amount": amount_arg,
        "pubkey_hash": pubkey_hash_arg,
        "recipient": serde_json::Value::Null,
    });
    let zone = zone::zone_state(profile);
    let pubkey_hash = parse_pubkey_hash_hex(pubkey_hash_arg)?;

    let block = zone.head()?;
    let auth_domain = zone.auth_domain(block)?;
    let fee = zone_tx_fee(&zone, profile, None)?;
    let producer_fee = profile.producer_fee;
    let producer_address = profile.producer_address.clone();

    // Pool must currently hold at least the fixed fees; otherwise even a
    // zero-value shield can't settle. E.6: the pool is now keyed by
    // (asset_id, pubkey_hash) — the user's --asset selects which
    // pool to drain.
    //
    // Phase E.5 (bug #2): both the burned rollup `fee` and the
    // producer-fee output note are denominated in tez (DAL slot publisher
    // liquidity argument), so when the user shields a non-tez asset the
    // kernel debits `v` from the (asset_id, pubkey_hash) pool and debits
    // `fee + producer_fee` from the separate (ASSET_TEZ, pubkey_hash)
    // pool. We mirror that split here: the asset pool funds `v`; the
    // user's tez pool (if shielding FA2) funds `fee + producer_fee`.
    // Without this client-side split, the wallet would either misreport
    // "insufficient balance" or build a request the kernel would reject
    // for an empty/underfunded tez pool.
    let is_tez_shield = asset_id == ASSET_TEZ;
    let pool_balance = zone
        .pool_balance(block, &asset_id, &pubkey_hash)?
        .ok_or_else(|| {
            format!(
                "deposit pool (asset_id {}, {}) not found or already drained",
                hex::encode(&asset_id),
                pubkey_hash_hex(&pubkey_hash),
            )
        })?;
    let tez_fees = fee
        .checked_add(producer_fee)
        .ok_or_else(|| "fee + producer_fee overflow".to_string())?;
    let asset_min_fees = if is_tez_shield {
        // Same pool covers tx_fee + producer_fee.
        tez_fees
    } else {
        // FA2 pool only covers v; the tez pool covers tx_fee + producer_fee.
        0
    };
    if pool_balance < asset_min_fees {
        return Err(format!(
            "deposit pool {} balance {} < required asset-side fees {} (tx_fee {} + producer_fee {})",
            pubkey_hash_hex(&pubkey_hash),
            pool_balance,
            asset_min_fees,
            fee,
            producer_fee,
        ));
    }
    // For FA2 shields, also verify the user's tez pool can cover
    // tx_fee + producer_fee. This mirrors the kernel-side check in
    // prepare_shield / prepare_durable_shield_commit so the wallet
    // catches the failure early instead of submitting a doomed
    // request.
    if !is_tez_shield {
        let tez_pool_balance = zone
            .pool_balance(block, &ASSET_TEZ, &pubkey_hash)?
            .ok_or_else(|| {
                format!(
                    "FA2 shield requires a tez deposit pool at {} to fund tx_fee + producer_fee ({}); none found",
                    pubkey_hash_hex(&pubkey_hash),
                    tez_fees,
                )
            })?;
        if tez_pool_balance < tez_fees {
            return Err(format!(
                "FA2 shield: tez deposit pool {} balance {} < tx_fee {} + producer_fee {} = {} (burned and producer fees are permanently tez)",
                pubkey_hash_hex(&pubkey_hash),
                tez_pool_balance,
                fee,
                producer_fee,
                tez_fees,
            ));
        }
    }
    let amount = match amount_arg {
        Some(a) => a,
        None => pool_balance - asset_min_fees,
    };
    let total_drain = amount
        .checked_add(asset_min_fees)
        .ok_or_else(|| "shield total draw overflow".to_string())?;
    if pool_balance < total_drain {
        return Err(format!(
            "deposit pool {} balance {} < requested draw {} (amount {} + asset-side fees {})",
            pubkey_hash_hex(&pubkey_hash),
            pool_balance,
            total_drain,
            amount,
            asset_min_fees,
        ));
    }

    let mut w = load_wallet(path)?;
    let pending_match =
        select_pending_deposit_by_asset_and_pubkey_hash(&w, &asset_id, &pubkey_hash)?;
    let blind = pending_match.blind;
    let address_index = pending_match.address_index;
    let stored_auth_domain = pending_match.auth_domain;

    if auth_domain != stored_auth_domain {
        return Err(format!(
            "auth_domain mismatch: kernel {} != local PendingDeposit {} for pool {}",
            short(&auth_domain),
            short(&stored_auth_domain),
            pubkey_hash_hex(&pubkey_hash),
        ));
    }

    // Recipient note is owned by the pool's auth tree (same auth_root /
    // auth_pub_seed). Build a `PaymentAddress` from the wallet's address
    // record so we can re-use the standard note builder.
    let (ek_v_recipient, _, ek_d_recipient, _) = w.kem_keys(address_index);
    let recipient_state = w
        .addresses
        .get(address_index as usize)
        .cloned()
        .ok_or_else(|| format!("missing wallet address record {}", address_index))?;
    let recipient = recipient_state.payment_address(&ek_v_recipient, &ek_d_recipient);

    let outgoing_seed = w.account().outgoing_seed;
    let note_recipient = build_output_note_with_outgoing_asset(
        &recipient,
        amount,
        &asset_id,
        None,
        &outgoing_seed,
        OutgoingNoteRole::ShieldOutput,
    )?;
    // Producer-fee note is permanently tez (liquidity argument; see
    // whitepaper §"Multiasset" fee rationale).
    let note_producer = build_output_note_with_outgoing(
        &producer_address,
        producer_fee,
        Some(b"dal"),
        &outgoing_seed,
        OutgoingNoteRole::ProducerFee,
    )?;

    // Phase E.6: asset_new = asset_id (user-supplied; ASSET_TEZ by
    // default). asset_producer stays tez permanently (producer-fee
    // liquidity argument).
    let sighash = shield_sighash(
        &auth_domain,
        &pubkey_hash,
        amount,
        fee,
        producer_fee,
        &note_recipient.cm,
        &note_producer.cm,
        &note_recipient.mh,
        &note_producer.mh,
        &asset_id,
    );

    let ask_j = derive_ask(&w.account().ask_base, address_index);
    let (key_idx, auth_root, auth_pub_seed, auth_path) = w.reserve_next_auth(address_index)?;
    if auth_root != recipient.auth_root || auth_pub_seed != recipient.auth_pub_seed {
        return Err(format!(
            "auth tree mismatch for address {}: reserved ({}, {}) but recipient state has ({}, {})",
            address_index,
            short(&auth_root),
            short(&auth_pub_seed),
            short(&recipient.auth_root),
            short(&recipient.auth_pub_seed),
        ));
    }
    let recomputed_pkh = deposit_pubkey_hash(&auth_domain, &auth_root, &auth_pub_seed, &blind);
    if recomputed_pkh != pubkey_hash {
        return Err(format!(
            "pubkey_hash mismatch: recomputed {} != requested {}",
            pubkey_hash_hex(&recomputed_pkh),
            pubkey_hash_hex(&pubkey_hash),
        ));
    }
    let sig = auth_sign(&ask_j, key_idx, &sighash);

    let proof = {
        // Phase B: +2 fields for asset_new + asset_producer.
        let total_fields: usize = 16 + AUTH_SIG_FELTS + AUTH_DEPTH + 5 + 2;
        let mut args: Vec<String> = Vec::with_capacity(1 + total_fields);
        args.push(felt_u64_to_hex(total_fields as u64));

        // Fixed prefix (16): public outputs first, then recipient witness, then auth_idx.
        args.push(felt_to_hex(&auth_domain));
        args.push(felt_to_hex(&pubkey_hash));
        args.push(felt_u64_to_hex(amount));
        args.push(felt_u64_to_hex(fee));
        args.push(felt_u64_to_hex(producer_fee));
        args.push(felt_to_hex(&note_recipient.cm));
        args.push(felt_to_hex(&note_producer.cm));
        args.push(felt_to_hex(&note_recipient.mh));
        args.push(felt_to_hex(&note_producer.mh));
        args.push(felt_to_hex(&auth_root));
        args.push(felt_to_hex(&auth_pub_seed));
        args.push(felt_to_hex(&recipient.nk_tag));
        args.push(felt_to_hex(&recipient.d_j));
        args.push(felt_to_hex(&note_recipient.rseed));
        args.push(felt_to_hex(&blind));
        args.push(felt_u64_to_hex(key_idx as u64));

        // LM-OTS signature chains (AUTH_SIG_FELTS).
        for s in &sig {
            args.push(felt_to_hex(s));
        }
        // Auth-tree siblings for `auth_idx = key_idx` (AUTH_DEPTH).
        for sib in &auth_path {
            args.push(felt_to_hex(sib));
        }

        // Producer-fee witness (5).
        args.push(felt_to_hex(&producer_address.auth_root));
        args.push(felt_to_hex(&producer_address.auth_pub_seed));
        args.push(felt_to_hex(&producer_address.nk_tag));
        args.push(felt_to_hex(&producer_address.d_j));
        args.push(felt_to_hex(&note_producer.rseed));

        // Phase E.6: asset_new (caller-selected) + asset_producer
        // (permanent tez). The kernel re-checks asset_new against
        // its registry; the circuit's commit recompute pins cm_new
        // to (d_j, v, asset_new).
        args.push(felt_to_hex(&asset_id));
        args.push(felt_to_hex(&ASSET_TEZ));

        let args_bytes = serde_json::to_string(&args)
            .map(|s| s.len() as u64)
            .unwrap_or(0);
        phase_event!("witness_built", { "args_count": args.len() as u64, "args_bytes": args_bytes });
        persist_wallet_and_make_proof(path, &w, pc, "run_shield", &args)?
    };

    save_wallet(path, &w)?;
    let req = ShieldReq {
        asset_id,
        pubkey_hash,
        fee,
        v: amount,
        producer_fee,
        proof,
        client_cm: note_recipient.cm,
        client_enc: note_recipient.enc,
        producer_cm: note_producer.cm,
        producer_enc: note_producer.enc,
    };
    let (op, payload) = zone::shield_operation(&req)?;
    let submission = submit_to_zone(profile, &op, &payload)?;
    // Mark every local PendingDeposit FOR THIS ASSET AND POOL as
    // consumed by *this* shield's recipient cm — overwriting any
    // previous cm recorded against the same (asset_id, pubkey_hash).
    // Multi-stage drains are legitimate (the core ledger explicitly
    // supports two distinct shields draining one pool), so the latest
    // cm is the one sync most likely sees in the next feed; older cms
    // are still tracked cumulatively in `w.notes`, so the prune
    // predicate in `apply_scan_feed` accepts an observation of any
    // prior cm too.
    //
    // Filtering by asset_id is load-bearing under multi-asset: an
    // FA2 shield and a tez shield can both target the same
    // pubkey_hash (the producer-fee tez pool sits at the same key as
    // the FA2 pool, see bug #2 fix). Stamping the tez PendingDeposit
    // with the FA2 shield's cm would falsely mark the tez pool as
    // drained and cause the prune predicate to evict a still-funded
    // tez record.
    for p in w
        .pending_deposits
        .iter_mut()
        .filter(|p| p.asset_id == asset_id && p.pubkey_hash == pubkey_hash)
    {
        p.shielded_cm = Some(note_recipient.cm);
    }
    save_wallet(path, &w)?;

    println!(
        "Submitted shield of {} from pool {} (fee {} + producer_fee {})",
        amount,
        pubkey_hash_hex(&pubkey_hash),
        fee,
        producer_fee
    );
    print_zone_submission(&submission);
    Ok(())
}

fn cmd_send(
    path: &str,
    profile: &ZoneProfile,
    to_path: &str,
    amount: u64,
    fee: Option<u64>,
    memo: Option<String>,
    recipient_asset_id: F,
    pc: &ProveConfig,
) -> Result<(), String> {
    // Upstream patch ④: phase event — entered the transfer path.
    phase_event!("op_started", {
        "kind": "transfer",
        "amount": amount,
        "deposit_id": serde_json::Value::Null,
        "recipient": to_path,
    });
    let zone = zone::zone_state(profile);
    let snapshot = zone.snapshot(zone.head()?)?;
    let fee = zone_tx_fee(&zone, profile, fee)?;
    let root = snapshot.current_root();

    let mut w = load_wallet(path)?;
    let outgoing_seed = w.account().outgoing_seed;
    let recipient = load_address(to_path)?;
    let producer_address = &profile.producer_address;

    // Multi-asset note selection.
    //   - When sending tez, we pick tez notes covering amount + fee
    //     + producer_fee (single asset class). change_1 takes the
    //     leftover tez, change_2 is a zero-value tez placeholder.
    //   - When sending an FA2 asset, we pick FA2 notes covering the
    //     recipient amount AND tez notes covering fee + producer_fee.
    //     change_1 carries the FA2 refund, change_2 carries the tez
    //     refund (producer-fee tez stays pinned via the circuit).
    //     The combined input count must still be <= MAX_INPUTS (5).
    let is_tez = recipient_asset_id == ASSET_TEZ;
    let mut selected: Vec<usize>;
    let change_primary: u64; // FA2 (or tez) refund routed to change_1
    let change_tez: u64; // tez refund routed to change_2
    let tez_fees = fee
        .checked_add(profile.producer_fee)
        .ok_or_else(|| "transfer total spend overflow".to_string())?;
    if is_tez {
        let total = amount
            .checked_add(tez_fees)
            .ok_or_else(|| "transfer total spend overflow".to_string())?;
        selected = w.select_notes_of_asset(&ASSET_TEZ, total)?;
        let sum_in: u128 = selected.iter().map(|&i| w.notes[i].v as u128).sum();
        change_primary = (sum_in - amount as u128 - tez_fees as u128) as u64;
        change_tez = 0;
    } else {
        // FA2 notes for the recipient amount.
        let fa2_idx = w.select_notes_of_asset(&recipient_asset_id, amount)?;
        let fa2_sum: u128 = fa2_idx.iter().map(|&i| w.notes[i].v as u128).sum();
        // Tez notes for the fees.
        let tez_idx = w.select_notes_of_asset(&ASSET_TEZ, tez_fees)?;
        let tez_sum: u128 = tez_idx.iter().map(|&i| w.notes[i].v as u128).sum();
        if fa2_idx.len() + tez_idx.len() > 5 {
            return Err(format!(
                "multi-asset transfer needs {} inputs ({} fa2 + {} tez) but the circuit caps inputs at 5 — consolidate notes first",
                fa2_idx.len() + tez_idx.len(),
                fa2_idx.len(),
                tez_idx.len(),
            ));
        }
        selected = Vec::with_capacity(fa2_idx.len() + tez_idx.len());
        selected.extend(fa2_idx);
        selected.extend(tez_idx);
        change_primary = (fa2_sum - amount as u128) as u64;
        change_tez = (tez_sum - tez_fees as u128) as u64;
    }
    let _sum_in_for_diag: u128 = selected.iter().map(|&i| w.notes[i].v as u128).sum();

    let nullifiers: Vec<F> = selected
        .iter()
        .map(|&i| note_nullifier(&w.notes[i]))
        .collect();

    // Recipient gets `amount` of `recipient_asset_id`.
    let note_1 = build_output_note_with_outgoing_asset(
        &recipient,
        amount,
        &recipient_asset_id,
        memo.as_deref().map(str::as_bytes),
        &outgoing_seed,
        OutgoingNoteRole::TransferRecipient,
    )?;

    let (change_state, _change_addr) = w.next_address()?;
    let (ek_v_c, _, ek_d_c, _) = w.kem_keys(change_state.index);
    let change_address = change_state.payment_address(&ek_v_c, &ek_d_c);
    // change_1 carries the primary refund — same asset as the
    // recipient (FA2 refund for FA2 transfers, tez refund for tez
    // transfers).
    let note_2 = build_output_note_with_outgoing_asset(
        &change_address,
        change_primary,
        &recipient_asset_id,
        None,
        &outgoing_seed,
        OutgoingNoteRole::TransferChange,
    )?;
    // change_2 carries the tez refund (only non-zero for FA2 transfers
    // that also spent tez to pay fees; tez transfers leave this as
    // a zero-value placeholder).
    let note_3 = build_output_note_with_outgoing(
        &change_address,
        change_tez,
        None,
        &outgoing_seed,
        OutgoingNoteRole::TransferChange,
    )?;
    let note_4 = build_output_note_with_outgoing(
        producer_address,
        profile.producer_fee,
        Some(b"dal"),
        &outgoing_seed,
        OutgoingNoteRole::ProducerFee,
    )?;

    let proof = {
        let auth_domain = snapshot.auth_domain;
        let n = selected.len();
        let mut args: Vec<String> = vec![];
        let mut cm_paths: Vec<Vec<F>> = vec![];
        let mut auth_paths: Vec<Vec<F>> = vec![];
        let mut auth_sigs: Vec<Vec<F>> = vec![];

        let nfs_for_sh = nullifiers.clone();
        let sighash = transfer_sighash(
            &auth_domain,
            &root,
            &nfs_for_sh,
            fee,
            &note_1.cm,
            &note_2.cm,
            &note_3.cm,
            &note_4.cm,
            &note_1.mh,
            &note_2.mh,
            &note_3.mh,
            &note_4.mh,
        );

        let mut ots_key_indices: Vec<u32> = vec![];
        let mut auth_pub_seeds: Vec<F> = vec![];
        let selected_notes: Vec<(usize, u32, F)> = selected
            .iter()
            .map(|&i| {
                (
                    w.notes[i].index,
                    w.notes[i].addr_index,
                    w.notes[i].auth_root,
                )
            })
            .collect();
        for &(tree_idx, addr_idx, stored_auth_root) in &selected_notes {
            let path_resp = snapshot.merkle_path(tree_idx)?;
            ensure_path_matches_root(&path_resp.root, &root, tree_idx)?;
            cm_paths.push(path_resp.siblings);
            let ask_j = derive_ask(&w.account().ask_base, addr_idx);
            let (key_idx, auth_root, auth_pub_seed, path) = w.reserve_next_auth(addr_idx)?;
            if auth_root != stored_auth_root {
                return Err(format!(
                    "auth_root mismatch for note at tree index {}",
                    tree_idx
                ));
            }
            auth_paths.push(path);
            auth_pub_seeds.push(auth_pub_seed);
            let sig = auth_sign(&ask_j, key_idx, &sighash);
            auth_sigs.push(sig);
            ots_key_indices.push(key_idx);
        }

        let total_fields =
            4 + 9 * n + n * DEPTH + n * AUTH_DEPTH + n * AUTH_SIG_FELTS + n + 9 * 4 + 1;
        args.push(felt_u64_to_hex(total_fields as u64));
        args.push(felt_u64_to_hex(n as u64));
        args.push(felt_to_hex(&auth_domain));
        args.push(felt_to_hex(&root));
        args.push(felt_u64_to_hex(fee));

        for (idx, &si) in selected.iter().enumerate() {
            let note = &w.notes[si];
            args.push(felt_to_hex(&note_nullifier(note)));
            args.push(felt_to_hex(&note.nk_spend));
            args.push(felt_to_hex(&note.auth_root));
            args.push(felt_to_hex(&auth_pub_seeds[idx]));
            args.push(felt_u64_to_hex(ots_key_indices[idx] as u64));
            args.push(felt_to_hex(&note.d_j));
            args.push(felt_u64_to_hex(note.v));
            args.push(felt_to_hex(&note.rseed));
            args.push(felt_u64_to_hex(note.index as u64));
        }

        for path in &cm_paths {
            for sib in path {
                args.push(felt_to_hex(sib));
            }
        }
        for path in &auth_paths {
            for sib in path {
                args.push(felt_to_hex(sib));
            }
        }
        for sig in &auth_sigs {
            for s in sig {
                args.push(felt_to_hex(s));
            }
        }

        // Multiasset: per-input asset tag from each selected note.
        for &si in &selected {
            args.push(felt_to_hex(&w.notes[si].asset_id));
        }

        // Output 1: recipient — asset = recipient_asset_id
        args.push(felt_to_hex(&note_1.cm));
        args.push(felt_to_hex(&recipient.d_j));
        args.push(felt_u64_to_hex(amount));
        args.push(felt_to_hex(&note_1.rseed));
        args.push(felt_to_hex(&recipient.auth_root));
        args.push(felt_to_hex(&recipient.auth_pub_seed));
        args.push(felt_to_hex(&recipient.nk_tag));
        args.push(felt_to_hex(&note_1.mh));
        args.push(felt_to_hex(&recipient_asset_id));

        // Output 2: change_1 — same asset as recipient (primary refund)
        args.push(felt_to_hex(&note_2.cm));
        args.push(felt_to_hex(&change_state.d_j));
        args.push(felt_u64_to_hex(change_primary));
        args.push(felt_to_hex(&note_2.rseed));
        args.push(felt_to_hex(&change_state.auth_root));
        args.push(felt_to_hex(&change_state.auth_pub_seed));
        args.push(felt_to_hex(&change_state.nk_tag));
        args.push(felt_to_hex(&note_2.mh));
        args.push(felt_to_hex(&recipient_asset_id));

        // Output 3: change_2 — always tez (carries the tez refund for
        // FA2 transfers, or zero-value placeholder for tez transfers)
        args.push(felt_to_hex(&note_3.cm));
        args.push(felt_to_hex(&change_state.d_j));
        args.push(felt_u64_to_hex(change_tez));
        args.push(felt_to_hex(&note_3.rseed));
        args.push(felt_to_hex(&change_state.auth_root));
        args.push(felt_to_hex(&change_state.auth_pub_seed));
        args.push(felt_to_hex(&change_state.nk_tag));
        args.push(felt_to_hex(&note_3.mh));
        args.push(felt_to_hex(&ASSET_TEZ));

        // Output 4: producer fee — permanently tez
        args.push(felt_to_hex(&note_4.cm));
        args.push(felt_to_hex(&producer_address.d_j));
        args.push(felt_u64_to_hex(profile.producer_fee));
        args.push(felt_to_hex(&note_4.rseed));
        args.push(felt_to_hex(&producer_address.auth_root));
        args.push(felt_to_hex(&producer_address.auth_pub_seed));
        args.push(felt_to_hex(&producer_address.nk_tag));
        args.push(felt_to_hex(&note_4.mh));
        args.push(felt_to_hex(&ASSET_TEZ));

        // primary_non_tez_asset — the asset_id the 2-accumulator
        // constraint accepts alongside tez. For tez-only transfers
        // this can be anything (constraint trivially satisfied), so
        // we pass ASSET_TEZ for determinism. For FA2 transfers this
        // is the recipient's asset.
        args.push(felt_to_hex(&recipient_asset_id));

        let args_bytes = serde_json::to_string(&args)
            .map(|s| s.len() as u64)
            .unwrap_or(0);
        phase_event!("witness_built", { "args_count": args.len() as u64, "args_bytes": args_bytes });
        persist_wallet_and_make_proof(path, &w, pc, "run_transfer", &args)?
    };

    save_wallet(path, &w)?;
    let req = TransferReq {
        root,
        nullifiers: nullifiers.clone(),
        fee,
        cm_1: note_1.cm,
        cm_2: note_2.cm,
        cm_3: note_3.cm,
        cm_4: note_4.cm,
        enc_1: note_1.enc,
        enc_2: note_2.enc,
        enc_3: note_3.enc,
        enc_4: note_4.enc,
        proof,
    };
    let (op, payload) = zone::transfer_operation(&req)?;
    let submission = submit_to_zone(profile, &op, &payload)?;
    // Upstream patch ①: pre-compute hex forms before nullifiers is moved
    // into register_pending_spend.
    let nullifiers_hex: Vec<String> = nullifiers.iter().map(hex::encode).collect();
    w.register_pending_spend(
        nullifiers,
        format!("transfer {}", amount),
        Some(submission.tx_hash.clone()),
    );
    save_wallet(path, &w)?;

    // Upstream patch ①.
    let cm_1_hex = hex::encode(&note_1.cm);
    let cm_2_hex = hex::encode(&note_2.cm);
    // producer_cm reports note_4 (the producer-fee note), not note_3
    // (the change_2 tez-refund note).
    let cm_4_hex = hex::encode(&note_4.cm);
    // `change` historically reported the tez refund. With multi-
    // asset transfers we have two refunds (primary and tez); preserve
    // the existing JSON key by reporting the primary-asset refund
    // there (matches the tez case exactly when sending tez) and add
    // a parallel tez-refund field for FA2 transfers.
    user_out!(
        json: {
            "amount" => amount,
            "fee" => fee,
            "dal_fee" => profile.producer_fee,
            "change" => change_primary,
            "change_tez" => change_tez,
            "nullifiers" => nullifiers_hex,
            "recipient_cm" => &cm_1_hex,
            "change_cm" => &cm_2_hex,
            "producer_cm" => &cm_4_hex,
        },
        human: "Submitted transfer of {} with fee {} + dal fee {} and change {}",
        amount, fee, profile.producer_fee, change_primary
    );
    print_zone_submission(&submission);
    Ok(())
}

fn cmd_unshield_zone(
    path: &str,
    profile: &ZoneProfile,
    amount: u64,
    fee: Option<u64>,
    recipient: &str,
    exit_asset_id: F,
    pc: &ProveConfig,
) -> Result<(), String> {
    // Upstream patch ④: phase event — entered the unshield path.
    phase_event!("op_started", {
        "kind": "unshield",
        "amount": amount,
        "deposit_id": serde_json::Value::Null,
        "recipient": recipient,
    });
    if amount == 0 {
        return Err("unshield requires non-zero amount (v_pub > 0)".into());
    }
    // The zone pays out tez only, for now (tezosx-tzel-runtime refuses an
    // unshield of any other asset).
    if exit_asset_id != ASSET_TEZ {
        return Err(format!(
            "the zone pays out tez only; cannot unshield asset {}",
            hex::encode(exit_asset_id)
        ));
    }
    let recipient = zone::zone_recipient(recipient)?;
    let zone = zone::zone_state(profile);
    let snapshot = zone.snapshot(zone.head()?)?;
    let fee = zone_tx_fee(&zone, profile, fee)?;
    let root = snapshot.current_root();

    let mut w = load_wallet(path)?;
    let outgoing_seed = w.account().outgoing_seed;
    let producer_address = &profile.producer_address;
    let is_tez_exit = exit_asset_id == ASSET_TEZ;
    let tez_fees = fee
        .checked_add(profile.producer_fee)
        .ok_or_else(|| "unshield total spend overflow".to_string())?;
    // Multi-asset note selection. Tez exits draw from a single pool
    // (amount + fee + producer_fee from tez). FA2 exits draw from
    // two pools: FA2 notes for the exit amount and tez notes for
    // fees (the producer fee stays pinned to tez).
    let mut selected: Vec<usize>;
    let change_primary: u64; // exit-asset refund routed to change_1
    let change_tez: u64; // tez refund routed to change_2 (FA2 exits)
    if is_tez_exit {
        let total = amount
            .checked_add(tez_fees)
            .ok_or_else(|| "unshield total spend overflow".to_string())?;
        selected = w.select_notes_of_asset(&ASSET_TEZ, total)?;
        let sum_in: u128 = selected.iter().map(|&i| w.notes[i].v as u128).sum();
        change_primary = (sum_in - amount as u128 - tez_fees as u128) as u64;
        change_tez = 0;
    } else {
        let fa2_idx = w.select_notes_of_asset(&exit_asset_id, amount)?;
        let fa2_sum: u128 = fa2_idx.iter().map(|&i| w.notes[i].v as u128).sum();
        let tez_idx = w.select_notes_of_asset(&ASSET_TEZ, tez_fees)?;
        let tez_sum: u128 = tez_idx.iter().map(|&i| w.notes[i].v as u128).sum();
        if fa2_idx.len() + tez_idx.len() > 5 {
            return Err(format!(
                "multi-asset unshield needs {} inputs ({} fa2 + {} tez) but the circuit caps inputs at 5 — consolidate notes first",
                fa2_idx.len() + tez_idx.len(),
                fa2_idx.len(),
                tez_idx.len(),
            ));
        }
        selected = Vec::with_capacity(fa2_idx.len() + tez_idx.len());
        selected.extend(fa2_idx);
        selected.extend(tez_idx);
        change_primary = (fa2_sum - amount as u128) as u64;
        change_tez = (tez_sum - tez_fees as u128) as u64;
    }

    let nullifiers: Vec<F> = selected
        .iter()
        .map(|&i| note_nullifier(&w.notes[i]))
        .collect();

    // change_1 carries the exit-asset refund (FA2 refund for FA2
    // exits, or the leftover tez for tez exits).
    let (cm_change, enc_change, change_data) = if change_primary > 0 {
        let (change_state, _change_addr) = w.next_address()?;
        let (ek_v_c, _, ek_d_c, _) = w.kem_keys(change_state.index);
        let change_address = change_state.payment_address(&ek_v_c, &ek_d_c);
        let note = build_output_note_with_outgoing_asset(
            &change_address,
            change_primary,
            &exit_asset_id,
            None,
            &outgoing_seed,
            OutgoingNoteRole::UnshieldChange,
        )?;
        let cd = ChangeData {
            d_j: change_state.d_j,
            rseed: note.rseed,
            auth_root: change_state.auth_root,
            auth_pub_seed: change_state.auth_pub_seed,
            nk_tag: change_state.nk_tag,
            mh: note.mh,
        };
        (note.cm, Some(note.enc), Some(cd))
    } else {
        (ZERO, None, None)
    };

    // change_2 carries the tez refund for FA2 exits (always tez).
    // For tez exits the slot is a zero-value placeholder.
    let (cm_change_2, enc_change_2, change_data_2) = if change_tez > 0 {
        let (change_state, _change_addr) = w.next_address()?;
        let (ek_v_c, _, ek_d_c, _) = w.kem_keys(change_state.index);
        let change_address = change_state.payment_address(&ek_v_c, &ek_d_c);
        let note = build_output_note_with_outgoing(
            &change_address,
            change_tez,
            None,
            &outgoing_seed,
            OutgoingNoteRole::UnshieldChange,
        )?;
        let cd = ChangeData {
            d_j: change_state.d_j,
            rseed: note.rseed,
            auth_root: change_state.auth_root,
            auth_pub_seed: change_state.auth_pub_seed,
            nk_tag: change_state.nk_tag,
            mh: note.mh,
        };
        (note.cm, Some(note.enc), Some(cd))
    } else {
        (ZERO, None, None)
    };
    let producer_note = build_output_note_with_outgoing(
        producer_address,
        profile.producer_fee,
        Some(b"dal"),
        &outgoing_seed,
        OutgoingNoteRole::ProducerFee,
    )?;

    let proof = {
        let auth_domain = snapshot.auth_domain;
        let n = selected.len();
        let mut args: Vec<String> = vec![];
        let mut cm_paths: Vec<Vec<F>> = vec![];
        let mut auth_paths: Vec<Vec<F>> = vec![];
        let mut auth_sigs: Vec<Vec<F>> = vec![];
        let mut auth_pub_seeds: Vec<F> = vec![];

        let recipient_f = hash(recipient.as_bytes());
        let mh_change_f = change_data.as_ref().map(|cd| cd.mh).unwrap_or(ZERO);
        let mh_change_2_f = change_data_2.as_ref().map(|cd| cd.mh).unwrap_or(ZERO);
        let sighash = unshield_sighash(
            &auth_domain,
            &root,
            &nullifiers,
            amount,
            &exit_asset_id,
            fee,
            &recipient_f,
            &cm_change,
            &mh_change_f,
            &cm_change_2,
            &mh_change_2_f,
            &producer_note.cm,
            &producer_note.mh,
        );

        let mut ots_key_indices: Vec<u32> = vec![];
        let selected_notes: Vec<(usize, u32, F)> = selected
            .iter()
            .map(|&i| {
                (
                    w.notes[i].index,
                    w.notes[i].addr_index,
                    w.notes[i].auth_root,
                )
            })
            .collect();
        for &(tree_idx, addr_idx, stored_auth_root) in &selected_notes {
            let path_resp = snapshot.merkle_path(tree_idx)?;
            ensure_path_matches_root(&path_resp.root, &root, tree_idx)?;
            cm_paths.push(path_resp.siblings);
            let ask_j = derive_ask(&w.account().ask_base, addr_idx);
            let (key_idx, auth_root, auth_pub_seed, path) = w.reserve_next_auth(addr_idx)?;
            if auth_root != stored_auth_root {
                return Err(format!(
                    "auth_root mismatch for note at tree index {}",
                    tree_idx
                ));
            }
            auth_paths.push(path);
            auth_pub_seeds.push(auth_pub_seed);
            let sig = auth_sign(&ask_j, key_idx, &sighash);
            auth_sigs.push(sig);
            ots_key_indices.push(key_idx);
        }

        // Phase B+C: N input asset + change_1 block (9) + change_2 block
        // (9) + fee block (8) + asset_pub + primary_non_tez_asset = N+28.
        let total = 6 + 9 * n + n * DEPTH + n * AUTH_DEPTH + n * AUTH_SIG_FELTS + n + 28;
        args.push(felt_u64_to_hex(total as u64));
        args.push(felt_u64_to_hex(n as u64));
        args.push(felt_to_hex(&auth_domain));
        args.push(felt_to_hex(&root));
        args.push(felt_u64_to_hex(amount));
        args.push(felt_u64_to_hex(fee));
        args.push(felt_to_hex(&recipient_f));

        for (idx, &si) in selected.iter().enumerate() {
            let note = &w.notes[si];
            args.push(felt_to_hex(&note_nullifier(note)));
            args.push(felt_to_hex(&note.nk_spend));
            args.push(felt_to_hex(&note.auth_root));
            args.push(felt_to_hex(&auth_pub_seeds[idx]));
            args.push(felt_u64_to_hex(ots_key_indices[idx] as u64));
            args.push(felt_to_hex(&note.d_j));
            args.push(felt_u64_to_hex(note.v));
            args.push(felt_to_hex(&note.rseed));
            args.push(felt_u64_to_hex(note.index as u64));
        }

        for path in &cm_paths {
            for sib in path {
                args.push(felt_to_hex(sib));
            }
        }
        for path in &auth_paths {
            for sib in path {
                args.push(felt_to_hex(sib));
            }
        }
        for sig in &auth_sigs {
            for s in sig {
                args.push(felt_to_hex(s));
            }
        }

        // Multiasset: per-input asset tag from each selected note.
        for &si in &selected {
            args.push(felt_to_hex(&w.notes[si].asset_id));
        }

        // change_1: primary refund (same asset as exit_asset_id when active;
        // all 8 slot fields must be zero / ASSET_TEZ when disabled to satisfy
        // UnshieldChangeSlot::commitment_or_zero in tzel-guest).
        if let Some(cd) = &change_data {
            args.push(felt_u64_to_hex(1));
            args.push(felt_to_hex(&cd.d_j));
            args.push(felt_u64_to_hex(change_primary));
            args.push(felt_to_hex(&cd.rseed));
            args.push(felt_to_hex(&cd.auth_root));
            args.push(felt_to_hex(&cd.auth_pub_seed));
            args.push(felt_to_hex(&cd.nk_tag));
            args.push(felt_to_hex(&cd.mh));
            args.push(felt_to_hex(&exit_asset_id));
        } else {
            args.push(felt_u64_to_hex(0));
            for _ in 0..7 {
                args.push("0x0".to_string());
            }
            args.push(felt_to_hex(&ASSET_TEZ));
        }

        // change_2: tez refund (only non-zero for FA2 exits).
        if let Some(cd) = &change_data_2 {
            args.push(felt_u64_to_hex(1));
            args.push(felt_to_hex(&cd.d_j));
            args.push(felt_u64_to_hex(change_tez));
            args.push(felt_to_hex(&cd.rseed));
            args.push(felt_to_hex(&cd.auth_root));
            args.push(felt_to_hex(&cd.auth_pub_seed));
            args.push(felt_to_hex(&cd.nk_tag));
            args.push(felt_to_hex(&cd.mh));
            args.push(felt_to_hex(&ASSET_TEZ));
        } else {
            args.push(felt_u64_to_hex(0));
            for _ in 0..7 {
                args.push("0x0".to_string());
            }
            args.push(felt_to_hex(&ASSET_TEZ));
        }

        args.push(felt_to_hex(&producer_address.d_j));
        args.push(felt_u64_to_hex(profile.producer_fee));
        args.push(felt_to_hex(&producer_note.rseed));
        args.push(felt_to_hex(&producer_address.auth_root));
        args.push(felt_to_hex(&producer_address.auth_pub_seed));
        args.push(felt_to_hex(&producer_address.nk_tag));
        args.push(felt_to_hex(&producer_note.mh));
        args.push(felt_to_hex(&ASSET_TEZ));

        // asset_pub (L1 exit asset) + primary_non_tez_asset (the
        // 2-accumulator witness). Both are the user's chosen exit
        // asset; for tez exits this collapses both accumulators
        // into the tez lane.
        args.push(felt_to_hex(&exit_asset_id));
        args.push(felt_to_hex(&exit_asset_id));

        let args_bytes = serde_json::to_string(&args)
            .map(|s| s.len() as u64)
            .unwrap_or(0);
        phase_event!("witness_built", { "args_count": args.len() as u64, "args_bytes": args_bytes });
        persist_wallet_and_make_proof(path, &w, pc, "run_unshield", &args)?
    };

    save_wallet(path, &w)?;
    let req = UnshieldReq {
        root,
        nullifiers: nullifiers.clone(),
        v_pub: amount,
        fee,
        recipient: recipient.clone(),
        cm_change,
        enc_change,
        cm_change_2,
        enc_change_2,
        cm_fee: producer_note.cm,
        enc_fee: producer_note.enc,
        proof,
    };
    let (op, payload) = zone::unshield_operation(&req, exit_asset_id)?;
    let submission = submit_to_zone(profile, &op, &payload)?;
    // Upstream patch ①: pre-compute hex forms before nullifiers is moved
    // into register_pending_spend.
    let nullifiers_hex: Vec<String> = nullifiers.iter().map(hex::encode).collect();
    w.register_pending_spend(
        nullifiers,
        format!("unshield {}", amount),
        Some(submission.tx_hash.clone()),
    );
    save_wallet(path, &w)?;

    // Upstream patch ①: emit a structured envelope.
    let change_cm_hex = if change_primary > 0 {
        Some(hex::encode(&cm_change))
    } else {
        None
    };
    let change_2_cm_hex = if change_tez > 0 {
        Some(hex::encode(&cm_change_2))
    } else {
        None
    };
    let outbox_note = "The zone pays the recipient, in its runtime, when it applies this unshield.";
    user_out!(
        json: {
            "amount" => amount,
            "fee" => fee,
            "dal_fee" => profile.producer_fee,
            // "change" historically meant the single refund (tez).
            // Keep that key as the primary-asset refund (exit-asset);
            // expose the tez refund separately for FA2 exits.
            "change" => change_primary,
            "change_tez" => change_tez,
            "recipient" => recipient,
            "nullifiers" => nullifiers_hex,
            "change_cm" => change_cm_hex,
            "change_2_cm" => change_2_cm_hex,
            "producer_cm" => hex::encode(&producer_note.cm),
            "outbox_note" => outbox_note,
        },
        human: "Submitted unshield of {} to {} with fee {} + producer fee {}",
        amount, recipient, fee, profile.producer_fee
    );
    print_zone_submission(&submission);
    if json_mode() {
        eprintln!("{}", outbox_note);
    } else {
        println!("{}", outbox_note);
    }
    Ok(())
}

struct PreparedTransferSubmit {
    selected: Vec<usize>,
    change: u64,
    req: TransferReq,
}

struct ChangeData {
    d_j: F,
    rseed: F,
    auth_root: F,
    auth_pub_seed: F,
    nk_tag: F,
    mh: F,
}

struct PreparedUnshieldSubmit {
    selected: Vec<usize>,
    change: u64,
    req: UnshieldReq,
}

fn prepare_transfer_skip_proof(
    w: &mut WalletFile,
    root: F,
    recipient: &PaymentAddress,
    amount: u64,
    fee: u64,
    dal_fee: u64,
    producer_address: &PaymentAddress,
    memo: Option<&str>,
) -> Result<PreparedTransferSubmit, String> {
    let total_spend = amount
        .checked_add(fee)
        .and_then(|value| value.checked_add(dal_fee))
        .ok_or_else(|| "transfer total spend overflow".to_string())?;
    let selected = w.select_notes(total_spend)?;
    let sum_in: u128 = selected.iter().map(|&i| w.notes[i].v as u128).sum();
    let change = (sum_in - amount as u128 - fee as u128 - dal_fee as u128) as u64;
    let nullifiers: Vec<F> = selected
        .iter()
        .map(|&i| {
            let n = &w.notes[i];
            nullifier(&n.nk_spend, &n.cm, n.index as u64)
        })
        .collect();
    let outgoing_seed = w.account().outgoing_seed;

    let note_1 = build_output_note_with_outgoing(
        recipient,
        amount,
        memo.map(str::as_bytes),
        &outgoing_seed,
        OutgoingNoteRole::TransferRecipient,
    )?;

    let (change_state, _change_addr) = w.next_address()?;
    let (ek_v_c, _, ek_d_c, _) = w.kem_keys(change_state.index);
    let change_address = change_state.payment_address(&ek_v_c, &ek_d_c);
    let note_2 = build_output_note_with_outgoing(
        &change_address,
        change,
        None,
        &outgoing_seed,
        OutgoingNoteRole::TransferChange,
    )?;
    // Phase C: cm_3 = zero-value tez change_2 placeholder.
    let note_3 = build_output_note_with_outgoing(
        &change_address,
        0,
        None,
        &outgoing_seed,
        OutgoingNoteRole::TransferChange,
    )?;
    let note_4 = build_output_note_with_outgoing(
        producer_address,
        dal_fee,
        Some(b"dal"),
        &outgoing_seed,
        OutgoingNoteRole::ProducerFee,
    )?;

    Ok(PreparedTransferSubmit {
        selected,
        change,
        req: TransferReq {
            root,
            nullifiers,
            fee,
            cm_1: note_1.cm,
            cm_2: note_2.cm,
            cm_3: note_3.cm,
            cm_4: note_4.cm,
            enc_1: note_1.enc,
            enc_2: note_2.enc,
            enc_3: note_3.enc,
            enc_4: note_4.enc,
            proof: Proof::TrustMeBro,
        },
    })
}

fn prepare_unshield_skip_proof(
    w: &mut WalletFile,
    root: F,
    amount: u64,
    fee: u64,
    dal_fee: u64,
    producer_address: &PaymentAddress,
    recipient: &str,
) -> Result<PreparedUnshieldSubmit, String> {
    let total_spend = amount
        .checked_add(fee)
        .and_then(|value| value.checked_add(dal_fee))
        .ok_or_else(|| "unshield total spend overflow".to_string())?;
    let selected = w.select_notes(total_spend)?;
    let sum_in: u128 = selected.iter().map(|&i| w.notes[i].v as u128).sum();
    let change = (sum_in - amount as u128 - fee as u128 - dal_fee as u128) as u64;
    let nullifiers: Vec<F> = selected
        .iter()
        .map(|&i| {
            let n = &w.notes[i];
            nullifier(&n.nk_spend, &n.cm, n.index as u64)
        })
        .collect();
    let outgoing_seed = w.account().outgoing_seed;

    let (cm_change, enc_change, _change_data) = if change > 0 {
        let (change_state, _change_addr) = w.next_address()?;
        let (ek_v_c, _, ek_d_c, _) = w.kem_keys(change_state.index);
        let change_address = change_state.payment_address(&ek_v_c, &ek_d_c);
        let note = build_output_note_with_outgoing(
            &change_address,
            change,
            None,
            &outgoing_seed,
            OutgoingNoteRole::UnshieldChange,
        )?;
        let cd = ChangeData {
            d_j: change_state.d_j,
            rseed: note.rseed,
            auth_root: change_state.auth_root,
            auth_pub_seed: change_state.auth_pub_seed,
            nk_tag: change_state.nk_tag,
            mh: note.mh,
        };
        (note.cm, Some(note.enc), Some(cd))
    } else {
        (ZERO, None, None)
    };
    let producer_note = build_output_note_with_outgoing(
        producer_address,
        dal_fee,
        Some(b"dal"),
        &outgoing_seed,
        OutgoingNoteRole::ProducerFee,
    )?;

    Ok(PreparedUnshieldSubmit {
        selected,
        change,
        req: UnshieldReq {
            root,
            nullifiers,
            v_pub: amount,
            fee,
            recipient: recipient.into(),
            cm_change,
            enc_change,
            cm_change_2: ZERO,
            enc_change_2: None,
            cm_fee: producer_note.cm,
            enc_fee: producer_note.enc,
            proof: Proof::TrustMeBro,
        },
    })
}

fn finalize_successful_spend(
    path: &str,
    w: &mut WalletFile,
    selected: &[usize],
) -> Result<(), String> {
    let mut to_remove = selected.to_vec();
    to_remove.sort_unstable();
    for &i in to_remove.iter().rev() {
        w.notes.remove(i);
    }
    save_wallet(path, w)
}

#[cfg(test)]
mod network_profile_tests {
    use super::*;
    fn sample_profile() -> ZoneProfile {
        super::tests::zone_profile_for_url("http://127.0.0.1:1")
    }

    #[test]
    fn network_profile_roundtrips_and_validates() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();
        let mut saved = sample_profile();
        saved.state_rpc_url = Some("http://127.0.0.1:2".into());
        saved.dal = Some(zone::DalPublisherProfile {
            dal_node_url: "http://127.0.0.1:3".into(),
            slots: vec![4, 5],
            source_alias: "publisher".into(),
            octez_client_bin: "octez-client".into(),
            octez_client_dir: None,
            octez_node_endpoint: "http://127.0.0.1:4".into(),
            octez_protocol: None,
        });
        let profile_path = default_network_profile_path(wallet_path_str);
        save_network_profile(&profile_path, &saved).expect("save profile");
        let loaded = load_required_network_profile(wallet_path_str).expect("saved profile");
        assert_eq!(loaded, saved);
        assert_eq!(loaded.state_rpc_url(), "http://127.0.0.1:2");

        let mut bad = sample_profile();
        bad.producer_fee = 0;
        assert!(save_network_profile(&profile_path, &bad)
            .unwrap_err()
            .contains("producer_fee"));
        let mut bad = sample_profile();
        bad.network = "shadownet".into();
        assert!(bad.validate().unwrap_err().contains("unsupported"));
        let mut bad = saved.clone();
        bad.dal.as_mut().unwrap().slots.clear();
        assert!(bad.validate().is_err());
    }

    /// Sync with a zone where the wallet's note was spent and its deposit
    /// pool drained: the finalize step asks the zone about the wallet's
    /// own nullifiers and pools, and prunes both.
    #[test]
    #[serial_test::serial(sync_checkpoint_hook)]
    fn sync_prunes_spent_notes_and_drained_pools() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();
        let mut wallet = super::tests::test_wallet(1);
        wallet.scanned = 0;
        let mut recoverable = std::collections::HashMap::new();
        recoverable.insert(0u64, (40u64, felt_tag(b"prune-note-0")));
        recoverable.insert(1u64, (60u64, felt_tag(b"prune-note-1")));
        let mut zone = sync_zone_for_window(&wallet, 3, &recoverable);
        let pkh_drained = felt_tag(b"prune-drained-pool");
        let pkh_funded = felt_tag(b"prune-funded-pool");
        for (pkh, shielded_cm) in [
            (pkh_drained, Some(zone.cms[2])),
            (pkh_funded, Some(zone.cms[2])),
        ] {
            wallet.pending_deposits.push(PendingDeposit {
                asset_id: ASSET_TEZ,
                pubkey_hash: pkh,
                blind: felt_tag(b"prune-blind"),
                address_index: 0,
                auth_domain: ZERO,
                amount: 10,
                operation_hash: None,
                shielded_cm,
            });
        }
        zone.pools.insert((ASSET_TEZ, pkh_funded), 7);
        save_wallet(wallet_path_str, &wallet).expect("save wallet");

        // First sync: both notes found, nothing spent.
        let url = super::tests::spawn_mock_zone(zone.clone());
        cmd_sync(
            wallet_path_str,
            &super::tests::zone_profile_for_url(&url),
            2,
        )
        .expect("first sync");
        let synced = load_wallet(wallet_path_str).expect("reload");
        assert_eq!(synced.scanned, 3);
        assert_eq!(synced.notes.len(), 2);
        // The drained pool's shield output was observed: pruned.
        assert_eq!(synced.pending_deposits.len(), 1);
        assert_eq!(synced.pending_deposits[0].pubkey_hash, pkh_funded);

        // Second sync: note 0 is spent.
        let spent = synced
            .notes
            .iter()
            .find(|n| n.index == 0)
            .map(note_nullifier)
            .expect("note 0");
        zone.nullifiers.insert(spent);
        let url = super::tests::spawn_mock_zone(zone);
        cmd_sync(
            wallet_path_str,
            &super::tests::zone_profile_for_url(&url),
            2,
        )
        .expect("second sync");
        let synced = load_wallet(wallet_path_str).expect("reload");
        assert_eq!(synced.notes.len(), 1);
        assert_eq!(synced.notes[0].index, 1);
    }

    #[cfg(unix)]
    #[test]
    fn network_profile_is_saved_with_private_file_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let profile_path = dir.path().join("wallet.network.json");
        let profile = sample_profile();

        save_network_profile(&profile_path, &profile).expect("save profile");

        let mode = std::fs::metadata(&profile_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn mutez_to_tez_string_formats_exact_tezos_amounts() {
        assert_eq!(mutez_to_tez_string(1), "0.000001");
        assert_eq!(mutez_to_tez_string(1_500_000), "1.5");
        assert_eq!(mutez_to_tez_string(2_000_000), "2");
    }

    #[test]
    fn derive_deposit_blind_distinguishes_master_sk_address_index_and_nonce() {
        // The blind feeds `pubkey_hash = H(0x04, auth_domain,
        // auth_root, auth_pub_seed, blind)`. If two distinct deposits
        // ever derive the same blind, the wallet would aggregate
        // them silently (and on wallet recovery from seed without
        // local nonce state, the user might be surprised). Ensure
        // each of the three inputs is folded into the blind.
        let master_a = ZERO;
        let mut master_b = ZERO;
        master_b[0] = 0x42;

        let blind_a0_n0 = derive_deposit_blind(&master_a, 0, 0);
        let blind_b0_n0 = derive_deposit_blind(&master_b, 0, 0);
        let blind_a1_n0 = derive_deposit_blind(&master_a, 1, 0);
        let blind_a0_n1 = derive_deposit_blind(&master_a, 0, 1);

        assert_ne!(blind_a0_n0, blind_b0_n0, "master_sk");
        assert_ne!(blind_a0_n0, blind_a1_n0, "address_index");
        assert_ne!(blind_a0_n0, blind_a0_n1, "deposit_nonce");
        assert_ne!(blind_a1_n0, blind_a0_n1);

        // Determinism: same inputs → same output (idempotent over
        // wallet restore for the same nonce).
        assert_eq!(blind_a0_n0, derive_deposit_blind(&master_a, 0, 0));
    }

    #[test]
    fn parse_pubkey_hash_hex_accepts_only_canonical_lowercase_hex() {
        // The CLI prints plain lowercase hex (no prefix) and accepts
        // exactly the same form back. The `0x` prefix and the
        // `deposit:` prefix used to be allowed as a convenience; both
        // are explicitly rejected now (no live system to be backwards-
        // compatible with).
        let mut sample = ZERO;
        for (i, b) in sample.iter_mut().enumerate() {
            *b = i as u8;
        }
        let hex = pubkey_hash_hex(&sample);

        // Round-trip: print → parse.
        assert_eq!(parse_pubkey_hash_hex(&hex).unwrap(), sample);

        // Old prefixed forms now reject.
        let err = parse_pubkey_hash_hex(&format!("0x{}", hex)).unwrap_err();
        assert!(err.contains("no `0x` prefix"), "{}", err);
        let err = parse_pubkey_hash_hex(&format!("0X{}", hex)).unwrap_err();
        assert!(err.contains("no `0x` prefix"), "{}", err);
        let err = parse_pubkey_hash_hex(&format!("deposit:{}", hex)).unwrap_err();
        assert!(err.contains("no `deposit:` prefix"), "{}", err);

        // Plain malformed inputs.
        assert!(parse_pubkey_hash_hex("nope").is_err());
        assert!(parse_pubkey_hash_hex("00").is_err());
        // 64 chars but uppercase: rejected.
        assert!(parse_pubkey_hash_hex(&hex.to_uppercase()).is_err());
        // 64 chars but with an embedded non-hex glyph.
        let bad = format!("{}g", &hex[..63]);
        assert!(parse_pubkey_hash_hex(&bad).is_err());
    }

    /// Phase E.6: parse_asset_id_hex accepts the canonical 64-char
    /// hex form (with or without the 0x prefix), short hex forms
    /// (left-padded with zeros), and the literal "tez"/"0"/empty
    /// shorthands for ASSET_TEZ.
    #[test]
    fn parse_asset_id_hex_accepts_canonical_and_shorthand_forms() {
        // Shorthands for tez.
        assert_eq!(parse_asset_id_hex("").unwrap(), ASSET_TEZ);
        assert_eq!(parse_asset_id_hex("tez").unwrap(), ASSET_TEZ);
        assert_eq!(parse_asset_id_hex("TEZ").unwrap(), ASSET_TEZ);
        assert_eq!(parse_asset_id_hex("0").unwrap(), ASSET_TEZ);

        // Round-trip a full 64-char hex.
        let mut sample = ZERO;
        for (i, b) in sample.iter_mut().enumerate() {
            *b = i as u8;
        }
        let hex = hex::encode(sample);
        assert_eq!(parse_asset_id_hex(&hex).unwrap(), sample);
        assert_eq!(parse_asset_id_hex(&format!("0x{}", hex)).unwrap(), sample);
        assert_eq!(parse_asset_id_hex(&format!("0X{}", hex)).unwrap(), sample);

        // Short forms left-pad with zeros.
        let derived = parse_asset_id_hex("dead").unwrap();
        assert_eq!(derived[30], 0xde);
        assert_eq!(derived[31], 0xad);
        for byte in &derived[..30] {
            assert_eq!(*byte, 0);
        }

        // Reject oversize and non-hex inputs.
        assert!(parse_asset_id_hex(&"0".repeat(65)).is_err());
        assert!(parse_asset_id_hex("xx").is_err());
    }

    /// Phase-event wire format is consumed by the daemon's runner.rs
    /// line-parser; pin the JSON shape so a careless rename here is
    /// caught at unit-test time instead of by a daemon-side panic.
    /// Stderr capture itself is exercised by integration tests
    /// downstream.
    #[test]
    fn phase_event_json_shape_round_trips() {
        let detail = serde_json::json!({"kind": "shield", "amount": 1000u64});
        let line = serde_json::json!({
            "event": "phase",
            "phase": "op_started",
            "ts": phase_event_now_ts(),
            "detail": detail,
        });
        let s = serde_json::to_string(&line).unwrap();

        let parsed: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(parsed["event"], "phase");
        assert_eq!(parsed["phase"], "op_started");
        assert!(parsed["ts"].is_string());
        assert!(parsed["detail"].is_object());

        // Timestamp is RFC3339-shaped: 4-2-2 T 2:2:2 Z = 20 chars.
        let ts = parsed["ts"].as_str().unwrap();
        assert_eq!(ts.len(), 20, "ts must be 20-char RFC3339 UTC: {}", ts);
        assert!(ts.ends_with('Z'));
        assert_eq!(&ts[4..5], "-");
        assert_eq!(&ts[7..8], "-");
        assert_eq!(&ts[10..11], "T");
        assert_eq!(&ts[13..14], ":");
        assert_eq!(&ts[16..17], ":");
    }

    /// Per-address breakdown aggregates `note.v` by `addr_index`, with
    /// pending-spent notes counted in `balance` but excluded from
    /// `available`. Empty addresses (no notes bound) still appear in
    /// the output so the UI can show "address #N — 0 ꜩ" for receiving
    /// addresses the user has derived but not yet been credited on.
    #[test]
    fn address_breakdown_aggregates_per_addr_index_excluding_pending() {
        let mut w = super::tests::test_wallet(3);
        let acc = w.account();
        let push_note = |w: &mut WalletFile, acc: &Account, addr_index: u32, value: u64| {
            let addr = w.addresses[addr_index as usize].clone();
            let nk_sp = derive_nk_spend(&acc.nk, &addr.d_j);
            let nk_tg = derive_nk_tag(&nk_sp);
            let otag = owner_tag(&addr.auth_root, &addr.auth_pub_seed, &nk_tg);
            // Each note needs a unique nullifier — random_felt is the
            // existing helper used in adjacent tests for the same job.
            let rseed = random_felt();
            let rcm = derive_rcm(&rseed);
            let cm = commit(&addr.d_j, value, &ASSET_TEZ, &rcm, &otag);
            w.notes.push(Note {
                nk_spend: nk_sp,
                nk_tag: nk_tg,
                auth_root: addr.auth_root,
                d_j: addr.d_j,
                v: value,
                rseed,
                cm,
                index: w.notes.len(),
                addr_index,
                asset_id: ASSET_TEZ,
            });
        };
        push_note(&mut w, &acc, 0, 100);
        push_note(&mut w, &acc, 0, 200);
        push_note(&mut w, &acc, 1, 50);
        // address #2 left empty.

        // Mark the second note on address 0 as pending-spent.
        let pending_nullifier = note_nullifier(&w.notes[1]);
        w.pending_spends.push(PendingSpend {
            nullifiers: vec![pending_nullifier],
            description: "test pending".into(),
            operation_hash: None,
        });

        let report = compute_address_breakdown(&w);
        assert_eq!(report.address_count, 3);
        assert_eq!(report.total, 350);
        assert_eq!(report.total_available, 150); // 100 + 50, the pending 200 excluded
        assert_eq!(report.addresses.len(), 3);

        let by_index: std::collections::HashMap<u32, &AddressEntry> =
            report.addresses.iter().map(|e| (e.index, e)).collect();
        let a0 = by_index[&0];
        assert_eq!(a0.balance, 300);
        assert_eq!(a0.available, 100);
        assert_eq!(a0.notes, 2);
        let a1 = by_index[&1];
        assert_eq!(a1.balance, 50);
        assert_eq!(a1.available, 50);
        assert_eq!(a1.notes, 1);
        let a2 = by_index[&2];
        assert_eq!(a2.balance, 0);
        assert_eq!(a2.available, 0);
        assert_eq!(a2.notes, 0);
    }

    #[test]
    fn tez_balance_helpers_and_address_breakdown_exclude_fa2_units() {
        let mut w = super::tests::test_wallet(2);
        let acc = w.account();
        let fa2_asset = derive_asset_id("KT1FA2IsolationTest");
        let push_note =
            |w: &mut WalletFile, acc: &Account, addr_index: u32, value: u64, asset_id: F| {
                let addr = w.addresses[addr_index as usize].clone();
                let nk_sp = derive_nk_spend(&acc.nk, &addr.d_j);
                let nk_tg = derive_nk_tag(&nk_sp);
                let otag = owner_tag(&addr.auth_root, &addr.auth_pub_seed, &nk_tg);
                let rseed = random_felt();
                let rcm = derive_rcm(&rseed);
                let cm = commit(&addr.d_j, value, &asset_id, &rcm, &otag);
                w.notes.push(Note {
                    nk_spend: nk_sp,
                    nk_tag: nk_tg,
                    auth_root: addr.auth_root,
                    d_j: addr.d_j,
                    v: value,
                    rseed,
                    cm,
                    index: w.notes.len(),
                    addr_index,
                    asset_id,
                });
            };

        push_note(&mut w, &acc, 0, 1_000, ASSET_TEZ);
        push_note(&mut w, &acc, 0, 2_000, ASSET_TEZ);
        push_note(&mut w, &acc, 0, 500_000, fa2_asset);
        push_note(&mut w, &acc, 1, 750_000, fa2_asset);

        // Mark one tez note (2_000) and one FA2 note (500_000) as pending-spent.
        let nf_tez = note_nullifier(&w.notes[1]);
        let nf_fa2 = note_nullifier(&w.notes[2]);
        w.pending_spends.push(PendingSpend {
            nullifiers: vec![nf_tez, nf_fa2],
            description: "mixed pending".into(),
            operation_hash: None,
        });

        assert_eq!(w.tez_balance(), 3_000);
        assert_eq!(w.tez_available_balance(), 1_000);
        assert_eq!(w.tez_pending_outgoing_balance(), 2_000);

        let report = compute_address_breakdown(&w);
        assert_eq!(report.total, 3_000);
        assert_eq!(report.total_available, 1_000);
        assert_eq!(report.addresses[0].balance, 3_000);
        assert_eq!(report.addresses[0].available, 1_000);
        assert_eq!(report.addresses[0].notes, 3);
        assert_eq!(report.addresses[1].balance, 0);
        assert_eq!(report.addresses[1].available, 0);
        assert_eq!(report.addresses[1].notes, 1);
    }

    #[test]
    fn civil_from_days_matches_known_dates() {
        // 1970-01-01 = 0 days since epoch
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        // 2000-02-29 = 11_016 days since epoch (covers leap day handling)
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        // 2026-04-25 = 20_568 days since epoch
        assert_eq!(civil_from_days(20_568), (2026, 4, 25));
    }

    /// `cmd_keygen` without `at_tree_size` preserves the legacy default
    /// (`scanned = 0`) so existing callers that don't yet pass the
    /// new flag aren't surprised. Locks the back-compat contract.
    #[test]
    fn cmd_keygen_defaults_scanned_to_zero() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.json");
        let path_str = path.to_str().unwrap();
        cmd_keygen(path_str, None).expect("init succeeds");
        let w = load_wallet(path_str).expect("load created wallet");
        assert_eq!(w.scanned, 0);
    }

    /// `at_tree_size = Some(0)` must be equivalent to `None` — both
    /// produce `scanned = 0`. Locks the boundary so a future rewrite
    /// that special-cases `Some(0)` differently (e.g. interprets it
    /// as "skip everything", which would be a u64 → usize sign-change
    /// footgun) breaks loudly.
    #[test]
    fn cmd_keygen_at_tree_size_zero_equals_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.json");
        let path_str = path.to_str().unwrap();
        cmd_keygen(path_str, Some(0)).expect("init succeeds");
        let w = load_wallet(path_str).expect("load created wallet");
        assert_eq!(w.scanned, 0);
    }

    /// `cmd_keygen` with `at_tree_size = N` writes `scanned = N` so
    /// the first sync only covers `[N..current_tree_size)` rather
    /// than `[0..current_tree_size)`. This is the load-bearing
    /// "skip historical scan" property: a brand-new wallet has
    /// received no notes prior to its creation, so the historical
    /// commits are guaranteed empty for it. On a long-running
    /// network this drops the first-sync wallclock from minutes
    /// to seconds.
    #[test]
    fn cmd_keygen_with_at_tree_size_initialises_scanned_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.json");
        let path_str = path.to_str().unwrap();
        cmd_keygen(path_str, Some(67_890)).expect("init succeeds");
        let w = load_wallet(path_str).expect("load created wallet");
        assert_eq!(w.scanned, 67_890);
    }

    /// Refuses to clobber an existing wallet file regardless of
    /// `at_tree_size` — the flag must not become an accidental reset
    /// path. Symmetric with the existing legacy-default behaviour.
    #[test]
    fn cmd_keygen_refuses_to_overwrite_existing_wallet() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.json");
        let path_str = path.to_str().unwrap();
        cmd_keygen(path_str, None).expect("first init");
        let err = cmd_keygen(path_str, Some(123)).expect_err("second init must refuse");
        assert!(err.contains("already exists"), "got: {err}");
    }

    // ════════════════════════════════════════════════════════════════════
    // Cooperative-yield sync (DEFAULT_CHECKPOINT_EVERY = 250)
    // ════════════════════════════════════════════════════════════════════

    /// Spawn a trivial child, wait for it to exit, and return its
    /// freshly-reaped PID. Used by stale-sentinel tests that need a
    /// "definitely dead" PID without relying on `kernel.pid_max` lore.
    /// Linux PID allocation is sequential, so the just-reaped PID will
    /// not recycle within any realistic test runtime.
    fn freshly_dead_pid() -> u32 {
        let mut child = std::process::Command::new("true")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn `true` to acquire a soon-dead PID");
        let pid = child.id();
        child
            .wait()
            .expect("wait `true` so its PID is reaped before we use it");
        pid
    }

    /// A zone of `tree_size` notes for a wallet scanning it.
    /// `recoverable_at` selects which note indices are recoverable by the
    /// test wallet (others are non-decryptable fillers — they exercise
    /// the "skip non-recoverable" path of `try_recover_note`).
    fn sync_zone_for_window(
        wallet: &WalletFile,
        tree_size: u64,
        recoverable_at: &std::collections::HashMap<u64, (u64, F)>, // index -> (value, rseed)
    ) -> super::tests::MockZone {
        let mut zone = super::tests::MockZone::default();
        for i in 0..tree_size {
            let nm = if let Some((value, rseed)) = recoverable_at.get(&i) {
                super::tests::note_memo_for_wallet_address(wallet, 0, *value, *rseed, None)
            } else {
                // A well-formed published note whose commitment does not
                // match its payload: `try_recover_note` returns None.
                let mut nm = super::tests::note_memo_for_wallet_address(
                    wallet,
                    0,
                    1,
                    felt_tag(format!("filler-rseed-{}", i).as_bytes()),
                    None,
                );
                nm.cm = felt_tag(format!("filler-cm-{}", i).as_bytes());
                nm
            };
            zone.push_note(&nm);
        }
        zone
    }

    // ---------------------------------------------------------------------
    // Sync-acceleration tests (P2): concurrent HTTP fetch + parallel decrypt.
    // ---------------------------------------------------------------------

    /// Sentinel pre-existing → cmd_sync exits at the first checkpoint.
    /// Confirms `w.scanned` advanced by exactly DEFAULT_CHECKPOINT_EVERY (the batch
    /// boundary) when tree_size > DEFAULT_CHECKPOINT_EVERY, and reflects the full
    /// tree_size when smaller.
    #[test]
    #[serial_test::serial(sync_checkpoint_hook)]
    fn cmd_sync_exits_at_first_checkpoint_when_sentinel_present() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();

        let mut wallet = super::tests::test_wallet(1);
        wallet.scanned = 0;
        save_wallet(wallet_path_str, &wallet).expect("save wallet");

        let tree_size: u64 = (DEFAULT_CHECKPOINT_EVERY as u64) * 3;
        let zone = sync_zone_for_window(&wallet, tree_size, &std::collections::HashMap::new());

        let base_url = super::tests::spawn_mock_zone(zone);
        let profile = super::tests::zone_profile_for_url(&base_url);

        // Pre-create the sentinel: first checkpoint must exit cleanly.
        let yield_path = wallet_yield_path(wallet_path_str);
        std::fs::write(&yield_path, b"yield").expect("write sentinel");

        cmd_sync(wallet_path_str, &profile, DEFAULT_CHECKPOINT_EVERY)
            .expect("sync should yield without error");

        let saved = load_wallet(wallet_path_str).expect("reload wallet");
        assert_eq!(
            saved.scanned, DEFAULT_CHECKPOINT_EVERY,
            "yielded sync should land exactly one checkpoint"
        );

        // Sentinel is the daemon's responsibility to remove; the CLI does
        // not touch it on exit.
        assert!(yield_path.exists(), "CLI must not remove caller's sentinel");
    }

    /// Resume after a mid-scan yield. Sets the sentinel via the test hook
    /// after the second checkpoint, then resumes. The recoverable note at
    /// index 7 / 75 is found in run 1 (pre-yield); the recoverable note at
    /// index 140 (post-yield) is found in run 2.
    ///
    /// **Tautology guard** (PR-#24 coverage audit, post-B1): the second
    /// run uses a *restricted* mock where notes `[0..trigger_at)` return
    /// 503. The correct shape — `cmd_sync` reads `w.scanned`
    /// (= trigger_at after the first run) and resumes from there —
    /// touches only notes `[trigger_at..tree_size)`, all of which are
    /// served. A regression that resets `w.scanned = 0` at the top of
    /// `cmd_sync` (the auditor's mutation) would re-issue
    /// fetches for the restricted range and the second `cmd_sync`
    /// call would Err out, failing this test loudly. Without this
    /// restriction, the original test passed under that mutation
    /// because both shapes converge on `final_state.scanned == tree_size`
    /// after enough work — it didn't actually verify "resumed from".
    #[test]
    #[serial_test::serial(sync_checkpoint_hook)]
    fn cmd_sync_resumes_from_checkpointed_cursor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();

        let mut wallet = super::tests::test_wallet(1);
        wallet.scanned = 0;
        save_wallet(wallet_path_str, &wallet).expect("save wallet");

        // Custom K=5 (not DEFAULT_CHECKPOINT_EVERY=50): the resume
        // semantics are independent of K, and the smaller fixture
        // means the per-note RPC + decode loop runs ~10x fewer times.
        // CI runtime is bounded by the org-level workflow cap on
        // ubuntu-latest; trimming this test from ~30s → ~3s buys
        // headroom for the full unit-tests job.
        let custom_k: usize = 5;
        let tree_size: u64 = (custom_k as u64) * 3 + 2;
        let trigger_at = custom_k * 2;

        let mut recoverable: std::collections::HashMap<u64, (u64, F)> =
            std::collections::HashMap::new();
        recoverable.insert(2, (101, felt_tag(b"resume-note-2")));
        recoverable.insert(7, (202, felt_tag(b"resume-note-7")));
        recoverable.insert(13, (303, felt_tag(b"resume-note-13")));

        // Mock #1 — full route set for the first run.
        let zone_full = sync_zone_for_window(&wallet, tree_size, &recoverable);
        let url_full = super::tests::spawn_mock_zone(zone_full);
        let profile_full = super::tests::zone_profile_for_url(&url_full);

        // Trip the sentinel after the second checkpoint (cursor reaches
        // 2 * custom_k). The hook fires at every checkpoint
        // boundary just before the existence-check.
        let yield_path = wallet_yield_path(wallet_path_str).to_path_buf();
        let yield_clone = yield_path.clone();
        set_sync_checkpoint_hook(move |_path, scanned| {
            if scanned == trigger_at {
                let _ = std::fs::write(&yield_clone, b"yield");
            }
        });

        cmd_sync(wallet_path_str, &profile_full, custom_k).expect("first sync should yield");

        let mid = load_wallet(wallet_path_str).expect("reload mid wallet");
        assert_eq!(
            mid.scanned, trigger_at,
            "resume cursor must reflect the last completed checkpoint"
        );
        let recovered_run1: std::collections::HashSet<usize> =
            mid.notes.iter().map(|n| n.index).collect();
        assert!(
            recovered_run1.contains(&2),
            "note at index 2 must be recovered before yield"
        );
        assert!(
            recovered_run1.contains(&7),
            "note at index 7 must be recovered before yield"
        );
        assert!(
            !recovered_run1.contains(&13),
            "note at index 13 lies past the yield boundary and must NOT be recovered yet"
        );

        // Mock #2 — restricted: the receipts of the blocks holding notes
        // [0..trigger_at) cannot be read. The resume run MUST NOT re-fetch
        // already-scanned indices; if it does (regression that ignores
        // `w.scanned`), the read error surfaces as an Err and the test
        // fails.
        let mut zone_restricted = sync_zone_for_window(&wallet, tree_size, &recoverable);
        // Note i lands in block i + 1.
        zone_restricted
            .failing_blocks
            .extend(1..=(trigger_at as u64));
        let url_restricted = super::tests::spawn_mock_zone(zone_restricted);
        let profile_restricted = super::tests::zone_profile_for_url(&url_restricted);

        // Resume: clear the sentinel and the hook; second run completes.
        clear_sync_checkpoint_hook();
        std::fs::remove_file(&yield_path).expect("remove sentinel");

        cmd_sync(wallet_path_str, &profile_restricted, custom_k)
            .expect("second sync should finish without re-fetching restricted indices");
        let final_state = load_wallet(wallet_path_str).expect("reload final wallet");
        assert_eq!(
            final_state.scanned, tree_size as usize,
            "second run must finish the scan"
        );
        let recovered_final: std::collections::HashSet<usize> =
            final_state.notes.iter().map(|n| n.index).collect();
        assert!(recovered_final.contains(&2));
        assert!(recovered_final.contains(&7));
        assert!(
            recovered_final.contains(&13),
            "note past the prior yield boundary must be recovered on resume"
        );
    }

    /// Three-iteration yield-then-resume — mirrors `cmd_sync_watch`'s
    /// loop body (`loop { cmd_sync(); sleep(); }`) without
    /// invoking the loop directly (the watch fn has no clean escape
    /// short of an error). Drives a sentinel that persists across two
    /// consecutive iterations, then is removed before the third —
    /// asserts cumulative state (`w.scanned`, `w.notes`) advances
    /// correctly through repeated yields without corruption.
    ///
    /// The load-bearing property: `seen_cms` is per-`cmd_sync`
    /// call (not process-global), but finalize reseeds `known_cms` with
    /// `w.notes.iter().map(|n| n.cm)` — so notes recovered in iter 1
    /// remain observed for the iter 3 prune even though that iteration's
    /// `seen_cms` only carries iter 3's batch. A regression that moved
    /// `seen_cms` to a process-local accumulator (or stopped folding
    /// `w.notes` into `known_cms`) would surface here.
    #[test]
    #[serial_test::serial(sync_checkpoint_hook)]
    fn cmd_sync_watch_loop_body_yields_twice_then_finishes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();

        let mut wallet = super::tests::test_wallet(1);
        wallet.scanned = 0;
        save_wallet(wallet_path_str, &wallet).expect("save wallet");

        // Custom K=5 (not DEFAULT_CHECKPOINT_EVERY=50): the
        // three-iteration yield semantics are independent of K, but
        // the per-note RPC + decode loop scales with `tree_size`. CI
        // runtime is bounded by an org-level workflow cap on
        // ubuntu-latest; trimming this test from ~70s → ~7s buys
        // headroom. Same shape as the resume test above.
        let custom_k: usize = 5;
        let tree_size: u64 = (custom_k as u64) * 3 + 2;

        // Recoverable notes spread across all three iterations so the
        // test can assert progressive recovery.
        let mut recoverable: std::collections::HashMap<u64, (u64, F)> =
            std::collections::HashMap::new();
        recoverable.insert(2, (101, felt_tag(b"watch-loop-note-iter1")));
        recoverable.insert(
            custom_k as u64 + 1,
            (202, felt_tag(b"watch-loop-note-iter2")),
        );
        recoverable.insert(
            (custom_k as u64) * 2 + 1,
            (303, felt_tag(b"watch-loop-note-iter3")),
        );

        let zone = sync_zone_for_window(&wallet, tree_size, &recoverable);
        let base_url = super::tests::spawn_mock_zone(zone);
        let profile = super::tests::zone_profile_for_url(&base_url);

        // Sentinel persists for iter 1 and iter 2. Use legacy `b"yield"`
        // content so the CLI treats it as live (no stale-PID unlink
        // races to coordinate against in this test).
        let yield_path = wallet_yield_path(wallet_path_str);
        std::fs::write(&yield_path, b"yield").expect("seed sentinel");

        // Iter 1: 0 → K, yield.
        cmd_sync(wallet_path_str, &profile, custom_k).expect("iter 1 yields cleanly");
        let after_iter1 = load_wallet(wallet_path_str).expect("reload after iter 1");
        assert_eq!(
            after_iter1.scanned, custom_k,
            "iter 1 must yield exactly at the first checkpoint"
        );
        let recovered_iter1: std::collections::HashSet<usize> =
            after_iter1.notes.iter().map(|n| n.index).collect();
        assert!(
            recovered_iter1.contains(&2),
            "iter 1 must have recovered the in-batch note (index 2)"
        );
        assert!(
            yield_path.exists(),
            "CLI does not unlink a live sentinel — daemon owns its lifecycle"
        );

        // Iter 2: K → 2K, yield. Sentinel still present.
        cmd_sync(wallet_path_str, &profile, custom_k)
            .expect("iter 2 yields cleanly with sentinel still live");
        let after_iter2 = load_wallet(wallet_path_str).expect("reload after iter 2");
        assert_eq!(
            after_iter2.scanned,
            custom_k * 2,
            "iter 2 must advance the cursor by another K"
        );
        let recovered_iter2: std::collections::HashSet<usize> =
            after_iter2.notes.iter().map(|n| n.index).collect();
        assert!(recovered_iter2.contains(&2), "iter 1 note must persist");
        assert!(
            recovered_iter2.contains(&(custom_k + 1)),
            "iter 2 must have recovered its in-batch note"
        );

        // Iter 3: sentinel removed → scan finishes.
        std::fs::remove_file(&yield_path).expect("remove sentinel before iter 3");
        cmd_sync(wallet_path_str, &profile, custom_k).expect("iter 3 finishes the scan");
        let final_state = load_wallet(wallet_path_str).expect("reload final");
        assert_eq!(
            final_state.scanned, tree_size as usize,
            "iter 3 must reach tree_size"
        );
        let recovered_final: std::collections::HashSet<usize> =
            final_state.notes.iter().map(|n| n.index).collect();
        assert!(recovered_final.contains(&2));
        assert!(recovered_final.contains(&(custom_k + 1)));
        assert!(
            recovered_final.contains(&(custom_k * 2 + 1)),
            "iter 3 must have recovered the post-yield note"
        );
    }

    /// Atomic-rename invariant: while the scan is running, a concurrent
    /// reader observes only fully-formed wallet.json snapshots. Since
    /// `save_wallet` writes to a temp file then atomic-renames, every read
    /// must serde-parse cleanly — never a half-written file.
    #[test]
    #[serial_test::serial(sync_checkpoint_hook)]
    fn cmd_sync_intermediate_wallet_is_always_parseable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap().to_string();

        let mut wallet = super::tests::test_wallet(1);
        wallet.scanned = 0;
        save_wallet(&wallet_path_str, &wallet).expect("save wallet");

        let tree_size: u64 = (DEFAULT_CHECKPOINT_EVERY as u64) * 4;
        let zone = sync_zone_for_window(&wallet, tree_size, &std::collections::HashMap::new());
        let base_url = super::tests::spawn_mock_zone(zone);
        let profile = super::tests::zone_profile_for_url(&base_url);

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_reader = stop.clone();
        let reader_path = wallet_path_str.clone();
        let reader = std::thread::spawn(move || {
            let mut reads = 0usize;
            while !stop_reader.load(std::sync::atomic::Ordering::SeqCst) {
                if let Ok(data) = std::fs::read_to_string(&reader_path) {
                    let parsed: Result<WalletFile, _> = serde_json::from_str(&data);
                    assert!(
                        parsed.is_ok(),
                        "intermediate wallet.json must always parse: {:?}",
                        parsed.err()
                    );
                    reads += 1;
                }
                std::thread::yield_now();
            }
            reads
        });

        cmd_sync(&wallet_path_str, &profile, DEFAULT_CHECKPOINT_EVERY).expect("sync should finish");
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let reads = reader.join().expect("reader thread");
        assert!(
            reads > 0,
            "reader thread must have observed at least one snapshot"
        );

        let final_state = load_wallet(&wallet_path_str).expect("reload final wallet");
        assert_eq!(final_state.scanned, tree_size as usize);
    }

    /// `cmd_sync` rejects `checkpoint_every = 0` early with a
    /// clear error message. Without this guard the inner `while
    /// w.scanned < tree_size` loop would compute `batch_end =
    /// w.scanned + 0 = w.scanned`, do zero work, never advance, and
    /// loop forever — a footgun in the CLI flag default that's
    /// trivially bypassable. Locks the validation contract so a future
    /// refactor can't silently drop the check.
    #[test]
    #[serial_test::serial(sync_checkpoint_hook)]
    fn cmd_sync_refuses_zero_checkpoint_every() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().expect("utf8 path");

        let wallet = super::tests::test_wallet(1);
        save_wallet(wallet_path_str, &wallet).expect("save wallet");

        // We don't even need a live mock-rollup — the validation must
        // fire before any RPC call. Use a profile pointing at a
        // deliberately-unreachable port to make this guarantee
        // explicit (a regression that lets the loop start would hang
        // on the connect, not pass).
        let profile = super::tests::zone_profile_for_url("http://127.0.0.1:1");

        let err = cmd_sync(wallet_path_str, &profile, 0)
            .expect_err("checkpoint_every = 0 must be rejected");
        assert!(
            err.contains("--checkpoint-every must be > 0"),
            "expected clear validation error, got: {err}",
        );
    }

    /// `cmd_sync` honours the runtime `checkpoint_every` parameter,
    /// not a hardcoded constant. Trips the sentinel via the test hook
    /// after the second batch boundary at K=7 (cursor=14) and asserts
    /// `wallet.json.scanned == 14` exactly. Without this test, a future
    /// regression that ignored the parameter and used `DEFAULT_CHECKPOINT_EVERY`
    /// internally would still pass every other cooperative-yield test
    /// (they all use the default). The `serial` attribute groups it
    /// with the other hook-using tests so the process-global
    /// `SYNC_CHECKPOINT_HOOK` is not raced.
    #[test]
    #[serial_test::serial(sync_checkpoint_hook)]
    fn cmd_sync_respects_custom_checkpoint_every() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();

        let mut wallet = super::tests::test_wallet(1);
        wallet.scanned = 0;
        save_wallet(wallet_path_str, &wallet).expect("save wallet");

        let custom_k: usize = 7;
        let trigger_at: usize = custom_k * 2;
        let tree_size: u64 = (custom_k as u64) * 5;

        let recoverable = std::collections::HashMap::new();
        let zone = sync_zone_for_window(&wallet, tree_size, &recoverable);
        let base_url = super::tests::spawn_mock_zone(zone);
        let profile = super::tests::zone_profile_for_url(&base_url);

        let yield_path = wallet_yield_path(wallet_path_str).to_path_buf();
        let yield_clone = yield_path.clone();
        set_sync_checkpoint_hook(move |_path, scanned| {
            if scanned == trigger_at {
                let _ = std::fs::write(&yield_clone, b"yield");
            }
        });

        cmd_sync(wallet_path_str, &profile, custom_k).expect("sync should yield without error");

        let saved = load_wallet(wallet_path_str).expect("reload wallet");
        assert_eq!(
            saved.scanned, trigger_at,
            "yielded sync at K={custom_k} must land exactly on the K-aligned cursor"
        );

        clear_sync_checkpoint_hook();
        let _ = std::fs::remove_file(&yield_path);
    }

    /// HTTP error mid-batch: a 5xx from the rollup-rpc partway through
    /// the scan must (a) propagate as Err to the caller, (b) leave
    /// `wallet.json.scanned` at the last successful checkpoint
    /// boundary (NOT at the failed cursor — that would risk a corrupt
    /// JSON write), and (c) not touch the sentinel either way (the
    /// daemon owns sentinel lifecycle, not the CLI).
    ///
    /// Walks-through: K=10, tree_size=35. Mock returns 503 on the
    /// note value lookup at index 15 (within the second batch
    /// [10..20)). First batch [0..10) succeeds and persists
    /// `scanned = 10`. Second batch fails on its 6th iteration; the
    /// in-RAM `w.scanned = 10` is never re-saved with a higher
    /// value. Caller sees Err. wallet.json on disk shows scanned=10.
    #[test]
    #[serial_test::serial(sync_checkpoint_hook)]
    fn cmd_sync_http_error_mid_batch_preserves_last_checkpoint() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();

        let mut wallet = super::tests::test_wallet(1);
        wallet.scanned = 0;
        save_wallet(wallet_path_str, &wallet).expect("save wallet");

        let custom_k: usize = 10;
        let tree_size: u64 = 35;

        let recoverable = std::collections::HashMap::new();
        let mut zone = sync_zone_for_window(&wallet, tree_size, &recoverable);

        // Fail the read of note 15 (block 16), in the second batch
        // [10..20): the inner `?` aborts the whole sync.
        zone.failing_blocks.insert(16);

        let base_url = super::tests::spawn_mock_zone(zone);
        let profile = super::tests::zone_profile_for_url(&base_url);

        // Pre-create a sentinel-NOT marker: assert the CLI doesn't
        // create the sentinel as part of error handling. We start
        // with no sentinel; verify it's still absent after the run.
        let yield_path = wallet_yield_path(wallet_path_str).to_path_buf();
        assert!(!yield_path.exists(), "sentinel must not pre-exist");

        let err =
            cmd_sync(wallet_path_str, &profile, custom_k).expect_err("sync must error on the 503");
        assert!(
            err.contains("sync failed") && err.contains("unavailable"),
            "error must reference the underlying RPC failure, got: {err}",
        );

        // Last successful checkpoint = first batch boundary (10).
        let saved = load_wallet(wallet_path_str).expect("reload wallet");
        assert_eq!(
            saved.scanned, custom_k,
            "scanned must reflect the last fully-completed batch (K={custom_k}), \
             not the cursor where the error fired"
        );

        // CLI must NOT have touched the sentinel — daemon owns that.
        assert!(
            !yield_path.exists(),
            "CLI must not create sentinel on error paths"
        );
    }

    /// Panic mid-batch: a panic from the test hook (simulating any
    /// unexpected unwind during the scan loop, e.g. a future Drop
    /// that touches FS state) must NOT corrupt wallet.json. The
    /// atomic-rename invariant guarantees the prior on-disk state
    /// survives intact. After the panic the wallet is reloadable
    /// and `scanned` reflects the last completed checkpoint.
    ///
    /// Drives: panic via `set_sync_checkpoint_hook` after the second
    /// checkpoint (cursor=20 with K=10). Use `catch_unwind` to
    /// observe the panic without aborting the test. Then reload
    /// wallet.json and assert it parses + cursor==20.
    #[test]
    #[serial_test::serial(sync_checkpoint_hook)]
    fn cmd_sync_panic_mid_batch_preserves_wallet_json() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap().to_string();

        let mut wallet = super::tests::test_wallet(1);
        wallet.scanned = 0;
        save_wallet(&wallet_path_str, &wallet).expect("save wallet");

        let custom_k: usize = 10;
        let tree_size: u64 = 35;

        let recoverable = std::collections::HashMap::new();
        let zone = sync_zone_for_window(&wallet, tree_size, &recoverable);
        let base_url = super::tests::spawn_mock_zone(zone);
        let profile = super::tests::zone_profile_for_url(&base_url);

        let panic_at: usize = custom_k * 2;
        set_sync_checkpoint_hook(move |_path, scanned| {
            if scanned == panic_at {
                panic!("simulated mid-batch unwind at scanned={scanned}");
            }
        });

        let path_for_thread = wallet_path_str.clone();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            cmd_sync(&path_for_thread, &profile, custom_k)
        }));
        clear_sync_checkpoint_hook();

        assert!(
            result.is_err(),
            "the hook must propagate panic out of cmd_sync"
        );

        // Wallet must still be parseable + cursor at the last
        // completed checkpoint (the panic fires AFTER the
        // save_wallet at scanned=panic_at, so panic_at IS the
        // committed value).
        let saved = load_wallet(&wallet_path_str).expect("wallet must still parse");
        assert_eq!(
            saved.scanned, panic_at,
            "panic after checkpoint write must preserve the just-written cursor"
        );
    }

    /// Stale-PID sentinel recovery: a daemon that crashed after
    /// `touch <wallet>.yield` but before `rm` would otherwise leave
    /// a permanent sentinel. Every subsequent sync would see it,
    /// exit at the first checkpoint, make K commits of progress,
    /// then exit again — wedged forever. The daemon writes its PID
    /// into the sentinel; the CLI checks `/proc/<pid>` and unlinks
    /// if dead.
    ///
    /// This test pre-creates the sentinel containing a guaranteed-dead
    /// PID (1 = init, never the daemon; in a sandbox it's PID 1 of the
    /// container, which on cargo-test is /proc/1 = the test runner —
    /// so we use a high PID that's definitely not running). Then runs
    /// sync against a small tree (K * 2). The CLI must remove the
    /// sentinel, scan everything, and finish with `scanned == tree_size`.
    #[test]
    #[serial_test::serial(sync_checkpoint_hook)]
    fn cmd_sync_recovers_from_stale_yield_sentinel() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();

        let mut wallet = super::tests::test_wallet(1);
        wallet.scanned = 0;
        save_wallet(wallet_path_str, &wallet).expect("save wallet");

        let custom_k: usize = 10;
        let tree_size: u64 = 25;

        let recoverable = std::collections::HashMap::new();
        let zone = sync_zone_for_window(&wallet, tree_size, &recoverable);
        let base_url = super::tests::spawn_mock_zone(zone);
        let profile = super::tests::zone_profile_for_url(&base_url);

        // Pre-create the sentinel with a deliberately-dead PID. Spawn
        // a trivial child, wait for it to exit, and use its
        // freshly-reaped PID. Linux PID allocation is sequential —
        // a just-reaped PID won't recycle until the allocator wraps
        // (millions of fork()s away), so this is robust regardless of
        // `kernel.pid_max` (default 32_768 on dev boxes, up to 4M on
        // container hosts where a hardcoded `999999` could be live).
        let yield_path = wallet_yield_path(wallet_path_str);
        let dead_pid = freshly_dead_pid();
        std::fs::write(&yield_path, format!("{}\n", dead_pid)).expect("write stale sentinel");
        assert!(yield_path.exists(), "sentinel must be present pre-sync");

        cmd_sync(wallet_path_str, &profile, custom_k)
            .expect("sync should complete after recovering from stale sentinel");

        // Scan ran to completion despite the pre-existing sentinel.
        let saved = load_wallet(wallet_path_str).expect("reload wallet");
        assert_eq!(
            saved.scanned, tree_size as usize,
            "stale sentinel must not stop the sync; scan must reach tree_size"
        );
        // CLI removed the stale sentinel during recovery.
        assert!(
            !yield_path.exists(),
            "stale sentinel must be unlinked during recovery"
        );
    }

    /// Forward-compat for legacy / non-PID sentinel content (e.g.
    /// existing tests that write `b"yield"`, or a daemon that hasn't
    /// caught up to writing PIDs yet). Non-numeric content must be
    /// treated as "live" — the CLI yields normally, just like the
    /// pre-stale-recovery behaviour. Without this, deploying the new
    /// CLI ahead of the new daemon would mis-classify every legacy
    /// sentinel as "stale" and break preemption.
    #[test]
    #[serial_test::serial(sync_checkpoint_hook)]
    fn cmd_sync_treats_legacy_sentinel_content_as_live() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();

        let mut wallet = super::tests::test_wallet(1);
        wallet.scanned = 0;
        save_wallet(wallet_path_str, &wallet).expect("save wallet");

        let custom_k: usize = 10;
        let tree_size: u64 = 30;

        let recoverable = std::collections::HashMap::new();
        let zone = sync_zone_for_window(&wallet, tree_size, &recoverable);
        let base_url = super::tests::spawn_mock_zone(zone);
        let profile = super::tests::zone_profile_for_url(&base_url);

        let yield_path = wallet_yield_path(wallet_path_str);
        // Non-numeric: a real daemon hasn't migrated to PID-content yet,
        // OR a test that pre-dates the recovery feature. Either way,
        // CLI must yield (treat as live).
        std::fs::write(&yield_path, b"yield").expect("write legacy sentinel");

        cmd_sync(wallet_path_str, &profile, custom_k)
            .expect("sync should yield without error on legacy sentinel");

        let saved = load_wallet(wallet_path_str).expect("reload wallet");
        assert_eq!(
            saved.scanned, custom_k,
            "legacy sentinel must trigger yield at the first checkpoint"
        );
        assert!(
            yield_path.exists(),
            "CLI must NOT unlink a live (non-PID) sentinel — the daemon owns lifecycle"
        );
    }

    /// `--watch` + `--checkpoint-every 0`: the validation in
    /// cmd_sync fires on the FIRST iteration (before any RPC
    /// call), the `?` propagates, and `cmd_sync_watch`'s
    /// outer `loop { cmd_sync(...)?; sleep; }` aborts cleanly.
    /// No infinite loop, no spurious progress, error message
    /// matches the validation surface.
    #[test]
    #[serial_test::serial(sync_checkpoint_hook)]
    fn cmd_sync_watch_with_zero_checkpoint_every_aborts_first_iter() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();

        let wallet = super::tests::test_wallet(1);
        save_wallet(wallet_path_str, &wallet).expect("save wallet");

        // Unreachable RPC URL — the validation must fire BEFORE any
        // RPC call. If the loop ever reaches the outer iteration
        // sleep, we'd deadline rather than fail-fast on the
        // unreachable URL: the test would hang well past its
        // budget. Asserts the validation is genuinely pre-RPC.
        let profile = super::tests::zone_profile_for_url("http://127.0.0.1:1");

        // interval_secs=1 because the loop only sleeps if
        // cmd_sync returns Ok — which it must NOT here.
        let err = cmd_sync_watch(wallet_path_str, &profile, 1, 0)
            .expect_err("watch + K=0 must abort before sleeping");
        assert!(
            err.contains("--checkpoint-every must be > 0"),
            "watch must surface the same validation error as a one-shot sync, \
             got: {err}",
        );
    }

    /// 2.C test (post-#25 review B1 rewrite): rayon parallel
    /// `try_recover_note` must return the same `Note`s as a single-threaded
    /// run AND must match an independent fixture-time oracle.
    ///
    /// Pre-fix shape (replaced): the test compared sequential
    /// `apply_scan_feed` against parallel `apply_scan_feed`. Both branches
    /// went through the same function, so a regression that dropped half
    /// the recoveries from `apply_scan_feed` failed both branches
    /// identically — the equality assertion still passed. Reviewer
    /// reproduced this by mutating `apply_scan_feed:5330-5334` to drop
    /// half the recoveries; the old test stayed green.
    ///
    /// Post-fix shape: build the fixture so we KNOW a priori which
    /// indices are recoverable and what their (cm, value) tuples are,
    /// then assert that BOTH the sequential and the parallel pass each
    /// produce exactly that oracle set — and that they match each other.
    /// Mutating the recover path to drop half of any input now fails the
    /// oracle equality on both branches, loud.
    ///
    /// The hot-path target is `apply_scan_feed_recover_batch` (the
    /// per-batch recover function `cmd_sync` calls), not the
    /// legacy `apply_scan_feed` (used only by the dead `cmd_scan` path).
    /// That's the function the rayon `par_iter` was added to in B2; this
    /// test pins the contract for the function callers actually hit.
    #[test]
    fn parallel_decrypt_returns_same_results_as_sequential() {
        // The recoverable wallet only has address 0 cached.
        let wallet = super::tests::test_wallet(1);

        // The "broader" wallet has two addresses cached (0 and 1) and
        // shares the same master_sk as `wallet` (per the test fixture).
        // We use it to mint notes against ADDRESS 1 — `wallet` only has
        // address 0 in its `addresses` list, so `try_recover_note`'s
        // per-address detect loop never sees address 1's KEM keys and
        // such notes are not recoverable for `wallet`. This is the
        // "same seed, different active address" non-recoverability
        // shape that mirrors a daemon's restricted-address profile.
        let broader = super::tests::test_wallet(2);
        let total = 50usize;

        // Each entry is `(memo, expected_recoverable, expected_value)`.
        // Indices [0..50): odd indices target address 0 (recoverable
        // for `wallet`); even indices target address 1 (only present in
        // `broader`, NOT recoverable for `wallet`).
        struct OracleEntry {
            memo: NoteMemo,
            expected_recoverable: bool,
            expected_value: u64,
        }
        let oracle: Vec<OracleEntry> = (0..total)
            .map(|i| {
                let mut rseed = ZERO;
                rseed[0] = (i & 0xff) as u8;
                rseed[1] = ((i >> 8) & 0xff) as u8;
                let recoverable = i % 2 == 1;
                let value = 100 + i as u64;
                let (target_wallet, addr_idx): (&WalletFile, u32) = if recoverable {
                    (&wallet, 0)
                } else {
                    (&broader, 1)
                };
                let mut nm = super::tests::note_memo_for_wallet_address(
                    target_wallet,
                    addr_idx,
                    value,
                    rseed,
                    Some(format!("memo-{i}").as_bytes()),
                );
                nm.index = i;
                OracleEntry {
                    memo: nm,
                    expected_recoverable: recoverable,
                    expected_value: value,
                }
            })
            .collect();

        let memos: Vec<NoteMemo> = oracle.iter().map(|o| o.memo.clone()).collect();
        let expected_recovered: Vec<(usize, F, u64)> = oracle
            .iter()
            .filter(|o| o.expected_recoverable)
            .map(|o| (o.memo.index, o.memo.cm, o.expected_value))
            .collect();
        assert!(
            !expected_recovered.is_empty(),
            "fixture must contain at least one recoverable note for the test to be load-bearing"
        );
        assert!(
            expected_recovered.len() < total,
            "fixture must contain at least one non-recoverable note so the test catches over-recovery"
        );

        let feed = NotesFeedResp {
            notes: memos.clone(),
            next_cursor: total,
        };

        // Sequential branch: force a one-thread rayon pool. `install`
        // makes any nested `par_iter` collapse to serial work.
        // `WalletFile` isn't `Clone`, so we round-trip it through serde
        // to get independent copies for each branch — recovery pushes
        // notes into `w.notes`, so we cannot share state across the two
        // runs.
        let wallet_json = serde_json::to_string(&wallet).expect("serialize wallet");
        let mut wallet_seq: WalletFile =
            serde_json::from_str(&wallet_json).expect("clone wallet via serde");
        let mut wallet_par: WalletFile =
            serde_json::from_str(&wallet_json).expect("clone wallet via serde");

        let pool_seq = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .expect("rayon single-thread pool");
        let mut seen_cms_seq: Vec<F> = Vec::new();
        let found_seq = pool_seq
            .install(|| apply_scan_feed_recover_batch(&mut wallet_seq, &feed, &mut seen_cms_seq));

        // Parallel branch: default global rayon pool.
        let mut seen_cms_par: Vec<F> = Vec::new();
        let found_par = apply_scan_feed_recover_batch(&mut wallet_par, &feed, &mut seen_cms_par);

        // Each branch matches the independently-computed oracle.
        assert_eq!(
            found_seq,
            expected_recovered.len(),
            "sequential branch must recover exactly the oracle set"
        );
        assert_eq!(
            found_par,
            expected_recovered.len(),
            "parallel branch must recover exactly the oracle set"
        );

        let seq_tuples: Vec<(usize, F, u64)> = wallet_seq
            .notes
            .iter()
            .map(|n| (n.index, n.cm, n.v))
            .collect();
        let par_tuples: Vec<(usize, F, u64)> = wallet_par
            .notes
            .iter()
            .map(|n| (n.index, n.cm, n.v))
            .collect();
        assert_eq!(
            seq_tuples, expected_recovered,
            "sequential branch tuples must match the oracle"
        );
        assert_eq!(
            par_tuples, expected_recovered,
            "parallel branch tuples must match the oracle"
        );
        // Cross-check: the two branches must agree on each other too.
        assert_eq!(seq_tuples, par_tuples);

        // `seen_cms` carries every batch cm (recoverable or not) for
        // the finalize-pin discipline. Both branches must produce the
        // same multiset, in input order (we extend, we don't sort).
        let expected_seen_cms: Vec<F> = memos.iter().map(|nm| nm.cm).collect();
        assert_eq!(
            seen_cms_seq, expected_seen_cms,
            "sequential branch must extend seen_cms with every batch cm in input order"
        );
        assert_eq!(
            seen_cms_par, expected_seen_cms,
            "parallel branch must extend seen_cms with every batch cm in input order"
        );

        // Cursor advance.
        assert_eq!(wallet_seq.scanned, total);
        assert_eq!(wallet_par.scanned, total);
    }
}

#[cfg(test)]
mod http_and_path_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// What the server does with one connection: close it after reading the
    /// request, as a restarting node or a proxy does, or answer with a status.
    #[derive(Clone, Copy)]
    enum Reply {
        Drop,
        Status(u16),
    }

    /// Serves one scripted reply per connection, then the last one forever.
    /// Returns the base URL and the number of connections accepted.
    fn scripted_server(script: Vec<Reply>, body: &'static str) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let n = seen.fetch_add(1, Ordering::SeqCst);
                let reply = script[n.min(script.len() - 1)];
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                match reply {
                    Reply::Drop => drop(stream),
                    Reply::Status(code) => {
                        let body = if code == 200 { body } else { "" };
                        let _ = stream.write_all(
                            format!(
                                "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                            .as_bytes(),
                        );
                    }
                }
            }
        });
        (format!("http://{addr}"), count)
    }

    #[test]
    fn a_bare_file_name_lives_in_the_current_directory() {
        use std::path::Path;
        assert_eq!(parent_dir_or_cwd(Path::new("alice.wallet")), Path::new("."));
        assert_eq!(parent_dir_or_cwd(Path::new("/")), Path::new("."));
        assert_eq!(
            parent_dir_or_cwd(Path::new("d/alice.wallet")),
            Path::new("d")
        );
        #[cfg(unix)]
        sync_parent_dir(Path::new("alice.wallet")).expect("cwd is openable");
    }

    fn get_text(url: &str) -> Result<String, String> {
        let resp =
            http_get_retrying(url, None).map_err(|e| http_get_error(&e, HTTP_GET_ATTEMPTS))?;
        resp.into_body()
            .read_to_string()
            .map_err(|e| format!("read response: {e}"))
    }

    fn get_text_allow_404(url: &str) -> Result<Option<String>, String> {
        match http_get_retrying(url, None) {
            Ok(resp) => resp
                .into_body()
                .read_to_string()
                .map(Some)
                .map_err(|e| format!("read response: {e}")),
            Err(ureq::Error::StatusCode(404)) => Ok(None),
            Err(e) => Err(http_get_error(&e, HTTP_GET_ATTEMPTS)),
        }
    }

    #[test]
    fn a_dropped_connection_is_retried() {
        let (url, count) = scripted_server(vec![Reply::Drop, Reply::Status(200)], "\"07\"");
        assert_eq!(get_text(&format!("{url}/v")).unwrap(), "\"07\"");
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_gateway_error_is_retried_and_a_404_is_an_answer() {
        let (url, count) = scripted_server(
            vec![Reply::Status(502), Reply::Status(503), Reply::Status(404)],
            "",
        );
        assert_eq!(get_text_allow_404(&format!("{url}/v")).unwrap(), None);
        assert_eq!(count.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn a_server_error_is_not_retried() {
        let (url, count) = scripted_server(vec![Reply::Status(500), Reply::Status(200)], "x");
        let err = get_text(&format!("{url}/v")).unwrap_err();
        assert!(!err.contains("unreachable"), "{err}");
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn an_unreachable_node_says_so_after_the_last_attempt() {
        let (url, count) = scripted_server(vec![Reply::Drop], "");
        let err = get_text(&format!("{url}/v")).unwrap_err();
        assert!(err.contains("node unreachable"), "{err}");
        assert_eq!(count.load(Ordering::SeqCst), HTTP_GET_ATTEMPTS);
    }

    #[test]
    fn a_refused_connection_says_the_node_is_unreachable() {
        // Bind then drop, so nothing listens on the port.
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let err = get_text(&format!("http://127.0.0.1:{port}/v")).unwrap_err();
        assert!(err.contains("node unreachable"), "{err}");
    }
}
