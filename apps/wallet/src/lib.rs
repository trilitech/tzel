use clap::{Parser, Subcommand};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use tzel_services::*;
use zone::{ZoneProfile, ZoneState as _, ZoneSubmission};

mod token;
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
    /// LM-OTS key index each address must skip to before it signs again,
    /// set when the wallet looks restored (see `apply_lms_floors`) and
    /// applied by `reserve_next_auth`. Kept apart from `ots_key_indices`,
    /// which always equals the address's BDS state.
    #[serde(default, skip_serializing_if = "std::collections::HashMap::is_empty")]
    ots_skip_to: std::collections::HashMap<u32, u32>,
    /// Notes a sync saw spent, archived rather than deleted: the spends come
    /// from the node's receipts, and a node that lied about them only hides
    /// notes until `tzel-wallet rescan` against an honest node restores them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    spent_notes: Vec<Note>,
    /// Token assets the user added (`tzel-wallet token add`): names,
    /// decimals and exponents for display and for building vault calls.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tokens: Vec<TrackedToken>,
    /// Recipients of this wallet's token unshields, by asset: the claims
    /// `tzel-wallet claims` looks up.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    claim_recipients: Vec<ClaimRecipient>,
    /// Notes of this wallet whose asset the sync could not tell: they
    /// decrypt, but no asset the wallet knows of gives their commitment (a
    /// note does not name its asset). Kept, and tried again by every sync,
    /// so a node that leaves an asset out of its list cannot make the wallet
    /// drop the note; tracking the token (`tzel-wallet token add`) recovers
    /// it at the next sync.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    unmatched_notes: Vec<UnmatchedNote>,
    /// The one-time keys this process reserved and has not yet persisted,
    /// as `(address index, key index)`: `persist_wallet_and_make_proof`
    /// checks them against the host-wide floor before any proof is made.
    #[serde(skip)]
    reserved_keys: Vec<(u32, u32)>,
}

/// A note of the wallet whose asset is not known yet (see
/// `WalletFile::unmatched_notes`): what its memo decrypted to.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct UnmatchedNote {
    index: usize,
    #[serde(with = "hex_f")]
    cm: F,
    addr_index: u32,
    v: u64,
    #[serde(with = "hex_f")]
    rseed: F,
    /// Its nullifier, which does not depend on the asset: a sync that sees
    /// it spent drops the record.
    #[serde(with = "hex_f")]
    nullifier: F,
}

/// A token asset the wallet tracks: an `asset_ref` (`token_ref;k=K`), and
/// what the user told the wallet about it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct TrackedToken {
    asset_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    /// The token's decimals, for amounts in tokens rather than base units.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    decimals: Option<u8>,
}

impl TrackedToken {
    fn asset(&self) -> Result<token::TokenAsset, String> {
        token::TokenAsset::parse_ref(&self.asset_ref)
    }
}

/// A recipient a token unshield of this wallet left a claim for.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct ClaimRecipient {
    #[serde(with = "hex_f")]
    asset_id: F,
    /// In the zone's form: `tezos:…` or `ethereum:0x…`.
    recipient: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct WalletAuthFloor {
    #[serde(with = "hex_f")]
    wallet_fingerprint: F,
    addr_counter: u32,
    #[serde(default)]
    ots_key_indices: std::collections::HashMap<u32, u32>,
    /// In a wallet's sidecar: the install ID (`host_install_id`) of the
    /// host that last saved the wallet. A sidecar naming another host, or
    /// none while this host keeps IDs, was written elsewhere: the wallet's
    /// directory was restored or synced here, and its sidecar cannot vouch
    /// for keys used on the other host. Absent from host-wide floors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct PendingSpend {
    #[serde(with = "hex_f_vec")]
    nullifiers: Vec<F>,
    description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    operation_hash: Option<String>,
    /// The zone's block number when the operation was submitted (its head
    /// right after the sequencer admitted it). Stamped by the first sync for
    /// a pending spend from before this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    submitted_at: Option<u64>,
    /// The size of the note tree whose root the proof is against (or, for
    /// a pending spend from before this field, an upper bound of it). The
    /// root stops being the zone's tip once the tree grows past it; see
    /// `expire_pending_spends`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_tree_size: Option<u64>,
    /// For a token unshield: the claim it leaves. Until a sync sees the
    /// unshield applied, it counts against the recipient's claim cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exit: Option<PendingExit>,
}

/// The claim a pending token unshield leaves.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct PendingExit {
    #[serde(with = "hex_f")]
    asset_id: F,
    /// In the zone's form: `tezos:…` or `ethereum:0x…`.
    recipient: String,
    amount: u64,
}

/// Blocks a pending spend's root must have been superseded for before the
/// wallet gives the spend up: the zone's root-validity window
/// ([`zone::ROOT_WINDOW_BLOCKS`]) plus a margin. See
/// `expire_pending_spends`.
const PENDING_SPEND_EXPIRY_BLOCKS: u64 = zone::ROOT_WINDOW_BLOCKS + PENDING_SPEND_EXPIRY_MARGIN;

/// The margin of [`PENDING_SPEND_EXPIRY_BLOCKS`] over the root window: off-by-ones in
/// how the window is counted, and a sequenced block that read the state of
/// a slightly earlier one, are covered many times over.
const PENDING_SPEND_EXPIRY_MARGIN: u64 = 1_000;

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

/// What a scan makes of a note of the feed that is the wallet's.
enum Recovered {
    Note(Note),
    /// It decrypts, but no known asset gives its commitment.
    Unmatched(UnmatchedNote),
}

impl NoteScanner<'_> {
    fn try_recover(&self, nm: &NoteMemo) -> Option<Recovered> {
        let mut unmatched = None;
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
                return Some(Recovered::Note(note));
            }
            if unmatched.is_none() {
                let nk_spend = derive_nk_spend(&self.acc.nk, &addr.d_j);
                unmatched = Some(UnmatchedNote {
                    index: nm.index,
                    cm: nm.cm,
                    addr_index: addr.index,
                    v,
                    rseed,
                    nullifier: nullifier(&nk_spend, &nm.cm, nm.index as u64),
                });
            }
        }
        unmatched.map(Recovered::Unmatched)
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
        match self.note_scanner().try_recover(nm)? {
            Recovered::Note(note) => Some(note),
            Recovered::Unmatched(_) => None,
        }
    }

    /// Try the unmatched notes again against the assets known now; the
    /// ones that match become notes. Returns how many did.
    fn retry_unmatched_notes(&mut self) -> usize {
        if self.unmatched_notes.is_empty() {
            return 0;
        }
        let acc = self.account();
        let mut found = 0usize;
        let mut still = Vec::new();
        for u in std::mem::take(&mut self.unmatched_notes) {
            let note = self
                .addresses
                .iter()
                .find(|a| a.index == u.addr_index)
                .and_then(|addr| {
                    self.recover_note_for_address(&acc, addr, u.v, u.rseed, u.cm, u.index)
                });
            match note {
                Some(note) => {
                    let known = self
                        .notes
                        .iter()
                        .any(|n| n.index == note.index && n.cm == note.cm);
                    if !known {
                        println!(
                            "  found: v={} cm={} index={} (its asset is known now)",
                            note.v,
                            short(&note.cm),
                            note.index
                        );
                        self.notes.push(note);
                        found += 1;
                    }
                }
                None => still.push(u),
            }
        }
        self.unmatched_notes = still;
        found
    }

    /// The non-tez assets the wallet itself knows of: its tracked tokens
    /// and its deposit pools. A sync tries them besides the zone's list, so
    /// a node that leaves an asset out cannot hide the wallet's notes of it.
    fn own_assets(&self) -> Vec<F> {
        let mut out: Vec<F> = self
            .tokens
            .iter()
            .filter_map(|t| t.asset().ok().map(|a| a.asset_id()))
            .collect();
        out.extend(self.pending_deposits.iter().map(|p| p.asset_id));
        out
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
        // After a restore, skip the keys a lost copy of the wallet may have
        // used, before signing with any.
        if let Some(&target) = self.ots_skip_to.get(&addr_index) {
            if bds.next_index < target {
                if target as usize >= AUTH_TREE_SIZE {
                    return Err(format!(
                        "LMS keys exhausted for address {} — generate a new address",
                        addr_index
                    ));
                }
                eprintln!(
                    "tzel-wallet: skipping one-time keys {}..{} of address {} (restored wallet)",
                    bds.next_index, target, addr_index
                );
                while bds.next_index < target {
                    bds.advance(&ask_j, &addr.auth_pub_seed)?;
                }
            }
            self.ots_skip_to.remove(&addr_index);
        }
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
        self.reserved_keys.push((addr_index, key_idx));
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

    #[cfg(test)]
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

    #[cfg(test)]
    fn register_pending_spend(
        &mut self,
        nullifiers: Vec<F>,
        description: String,
        operation_hash: Option<String>,
        submitted_at: Option<u64>,
        root_tree_size: Option<u64>,
    ) {
        self.pending_spends.push(PendingSpend {
            nullifiers,
            description,
            operation_hash,
            submitted_at,
            root_tree_size,
            exit: None,
        });
    }

    /// The units of `asset_id` this wallet's pending token unshields leave
    /// `recipient` as claims.
    fn pending_exit_units(&self, asset_id: &F, recipient: &str) -> u128 {
        self.pending_spends
            .iter()
            .filter_map(|p| p.exit.as_ref())
            .filter(|e| e.asset_id == *asset_id && e.recipient == recipient)
            .map(|e| u128::from(e.amount))
            .sum()
    }

    fn wallet_auth_floor(&self) -> WalletAuthFloor {
        let mut ots_key_indices = self.ots_key_indices.clone();
        let pending = self.ots_skip_to.iter().map(|(&j, &n)| (j, n));
        for (index, next_index) in self
            .addresses
            .iter()
            .map(|addr| (addr.index, addr.bds.next_index))
            .chain(pending)
        {
            ots_key_indices
                .entry(index)
                .and_modify(|current| *current = (*current).max(next_index))
                .or_insert(next_index);
        }
        WalletAuthFloor {
            wallet_fingerprint: hash(&self.master_sk),
            addr_counter: self.addr_counter,
            ots_key_indices,
            host_id: None,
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
        indexed.sort_by_key(|a| std::cmp::Reverse(a.1));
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

    /// The notes a transfer or unshield of `amount` of `asset` spends, and
    /// its change. The burned fee and the producer fee (`tez_fees`) are
    /// always tez: a tez spend covers `amount + tez_fees` from tez notes, its
    /// change in `change_primary`; a token spend covers `amount` from notes
    /// of the token (change `change_primary`, of the token) and `tez_fees`
    /// from tez notes (change `change_tez`). At most `MAX_INPUTS` notes in
    /// all, the circuit's cap.
    fn select_spend(
        &self,
        asset: &F,
        amount: u64,
        tez_fees: u64,
    ) -> Result<SpendSelection, String> {
        let sum =
            |idx: &[usize]| -> u128 { idx.iter().map(|&i| u128::from(self.notes[i].v)).sum() };
        let change = |sum: u128, spent: u128| -> Result<u64, String> {
            u64::try_from(sum - spent)
                .map_err(|_| "the change does not fit a note: spend smaller notes".to_string())
        };
        if *asset == ASSET_TEZ {
            let total = amount
                .checked_add(tez_fees)
                .ok_or_else(|| "total spend overflow".to_string())?;
            let selected = self.select_notes_of_asset(&ASSET_TEZ, total)?;
            let change_primary = change(sum(&selected), u128::from(total))?;
            return Ok(SpendSelection {
                selected,
                change_primary,
                change_tez: 0,
            });
        }
        let token_idx = self.select_notes_of_asset(asset, amount)?;
        let tez_idx = if tez_fees == 0 {
            vec![]
        } else {
            self.select_notes_of_asset(&ASSET_TEZ, tez_fees)
                .map_err(|e| format!("{e} (the fees of a token operation are paid in tez)"))?
        };
        if token_idx.len() + tez_idx.len() > zone::wire::MAX_INPUTS {
            return Err(format!(
                "this spend needs {} inputs ({} of the token + {} tez for the fees) but the \
                 circuit caps inputs at {} — consolidate notes first",
                token_idx.len() + tez_idx.len(),
                token_idx.len(),
                tez_idx.len(),
                zone::wire::MAX_INPUTS,
            ));
        }
        let change_primary = change(sum(&token_idx), u128::from(amount))?;
        let change_tez = change(sum(&tez_idx), u128::from(tez_fees))?;
        let mut selected = token_idx;
        selected.extend(tez_idx);
        Ok(SpendSelection {
            selected,
            change_primary,
            change_tez,
        })
    }

    /// Tez-only convenience for callers that haven't been generalised
    /// to multi-asset yet. New code should call `select_notes_of_asset`
    /// directly with an explicit asset_id.
    #[cfg(test)]
    fn select_notes(&self, amount: u64) -> Result<Vec<usize>, String> {
        self.select_notes_of_asset(&ASSET_TEZ, amount)
    }
}

/// What [`WalletFile::select_spend`] picked.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SpendSelection {
    /// Indices into the wallet's notes: those of the spent asset first.
    selected: Vec<usize>,
    /// Change of the spent asset.
    change_primary: u64,
    /// Change of the tez that paid the fees of a token spend (0 for tez).
    change_tez: u64,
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

/// Load a wallet and bring its LM-OTS state up to every floor recorded for
/// it: the wallet file, its sidecar, and the host-wide floor. A wallet that
/// looks restored (no sidecar of its own, behind a floor, or last saved on
/// another host: `sidecar_written_elsewhere`) also skips a random number of
/// keys on every address before it signs again (`apply_lms_floors`).
fn load_wallet(path: &str) -> Result<WalletFile, String> {
    warn_if_wallet_permissions_are_too_open(path);
    let data = std::fs::read_to_string(path).map_err(|e| format!("read wallet: {}", e))?;
    let mut wallet: WalletFile =
        serde_json::from_str(&data).map_err(|e| format!("parse wallet: {}", e))?;
    let fingerprint = hash(&wallet.master_sk);
    let sidecar = read_wallet_auth_floor(path, &fingerprint)?;
    let host = read_host_auth_floor(&fingerprint)?;
    let bypass = std::env::var(ACCEPT_MISSING_LMS_FLOOR_ENV).as_deref() == Ok("1");
    refuse_signed_wallet_without_floor(path, &wallet, sidecar.is_some(), host.is_some(), bypass)?;
    // Every save writes the sidecar: a wallet with addresses but no sidecar
    // of its own was copied or restored. One whose sidecar was written on
    // another host was restored or synced here.
    let elsewhere = match (&sidecar, host_floor_dir()) {
        (Some(sidecar), Some(_)) => {
            sidecar_written_elsewhere(sidecar, host.is_some(), read_host_install_id()?.as_deref())
        }
        _ => false,
    };
    let copied = (sidecar.is_none() && wallet.addr_counter > 0) || elsewhere;
    let floors: Vec<&WalletAuthFloor> = sidecar.iter().chain(host.iter()).collect();
    if apply_lms_floors(&mut wallet, &floors, copied, &mut lms_restore_skip) {
        eprintln!(
            "tzel-wallet: warning — this wallet looks restored or copied (no LMS floor of its \
             own at `{}`, or behind a recorded floor): every address skips {} to {} one-time keys \
             before it signs again, so keys a lost copy may have used are not reused.",
            wallet_auth_floor_path(path).display(),
            LMS_RESTORE_SKIP_MIN,
            LMS_RESTORE_SKIP_MAX,
        );
    }
    wallet.materialize_addresses()?;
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
    save_wallet_checked(path, w, &[])
}

/// `save_wallet`, holding the host-wide floor's lock throughout, after
/// checking that no other copy of the wallet on this host has used any of
/// the one-time keys in `reserved` (`(address index, key index)`): the
/// host-wide floor is read again under the lock, and a key index below an
/// address's floor there is refused. Two copies of one wallet (at two
/// paths: the per-wallet lock does not see the other) that both loaded the
/// same state can each reserve the same key; whichever persists second is
/// refused here, before its proof is made.
fn save_wallet_checked(path: &str, w: &WalletFile, reserved: &[(u32, u32)]) -> Result<(), String> {
    let fingerprint = hash(&w.master_sk);
    let _host_lock = lock_host_auth_floor(&fingerprint)?;
    if !reserved.is_empty() {
        if let Some(host) = read_host_auth_floor(&fingerprint)? {
            check_reserved_keys_against_floor(&host, reserved)?;
        }
    }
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

/// Write the wallet's floors: its sidecar and the host-wide one. Called by
/// every `save_wallet`, which holds the host-wide floor's lock, so a
/// reserved one-time key is recorded in all of them before the signature
/// leaves the wallet. The sidecar names this
/// host's install ID (created and made durable first), so a copy of the
/// directory loaded on another host is seen as restored.
fn save_wallet_auth_floor(path: &str, floor: &WalletAuthFloor) -> Result<(), String> {
    let mut sidecar = floor.clone();
    sidecar.host_id = host_install_id()?;
    write_auth_floor_file(&wallet_auth_floor_path(path), &sidecar, "wallet auth floor")?;
    save_host_auth_floor_locked(floor)
}

/// Whether the wallet's `sidecar` was written on another host than this
/// one, whose install ID is `this_host` (`None`: this host has never saved a
/// wallet): the sidecar names another host's ID, or names one while this
/// host has none, or (a sidecar from before install IDs) shows signatures
/// that this host's floor (`has_host_floor`) never recorded. A restored or
/// synced wallet directory brings its sidecar along, so the sidecar alone
/// cannot tell what the other host signed after it.
fn sidecar_written_elsewhere(
    sidecar: &WalletAuthFloor,
    has_host_floor: bool,
    this_host: Option<&str>,
) -> bool {
    let sidecar_signed = sidecar.ots_key_indices.values().any(|next| *next > 0);
    match (&sidecar.host_id, this_host) {
        (Some(theirs), Some(ours)) => theirs != ours || (!has_host_floor && sidecar_signed),
        (Some(_), None) => true,
        (None, _) => !has_host_floor && sidecar_signed,
    }
}

/// The file in the host-wide floor directory holding this host's install
/// ID: random, made once per host (per state directory), never copied with
/// a wallet.
const HOST_INSTALL_ID_FILE: &str = "install-id";

fn host_install_id_path() -> Option<PathBuf> {
    host_floor_dir().map(|dir| dir.join(HOST_INSTALL_ID_FILE))
}

/// This host's install ID, if it has one yet. `None` too when there is no
/// host-wide floor directory.
fn read_host_install_id() -> Result<Option<String>, String> {
    let Some(path) = host_install_id_path() else {
        return Ok(None);
    };
    match std::fs::read_to_string(&path) {
        Ok(data) => {
            let id = data.trim();
            if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "host install ID {} is malformed (delete it: the wallets saved on this \
                     host then skip ahead once in their one-time keys)",
                    path.display()
                ));
            }
            Ok(Some(id.to_ascii_lowercase()))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!(
            "read host install ID {}: {} (set {} to move it)",
            path.display(),
            err,
            LMS_STATE_DIR_ENV
        )),
    }
}

/// This host's install ID, made (durably: fsync, link into place, fsync the
/// directory) if it has none. `None` when there is no host-wide floor
/// directory. Two processes making it at once agree: the link refuses to
/// replace an ID already in place, and the loser reads the winner's.
fn host_install_id() -> Result<Option<String>, String> {
    if let Some(id) = read_host_install_id()? {
        return Ok(Some(id));
    }
    let Some(path) = host_install_id_path() else {
        return Ok(None);
    };
    let dir = parent_dir_or_cwd(&path);
    std::fs::create_dir_all(dir).map_err(|e| {
        format!(
            "create host-wide LMS floor directory {}: {} (set {} to move it)",
            dir.display(),
            e,
            LMS_STATE_DIR_ENV
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    let id = hex::encode(random_felt());
    write_private_file_once(&path, id.as_bytes(), "host install ID")?;
    read_host_install_id()?
        .map(Some)
        .ok_or_else(|| format!("host install ID {} vanished", path.display()))
}

fn write_auth_floor_file(
    floor_path: &Path,
    floor: &WalletAuthFloor,
    label: &str,
) -> Result<(), String> {
    let data =
        serde_json::to_string_pretty(floor).map_err(|e| format!("serialize {}: {}", label, e))?;
    let (tmp, mut file) = create_private_temp_file(floor_path, label)?;
    file.write_all(data.as_bytes())
        .map_err(|e| format!("write {} tmp: {}", label, e))?;
    file.sync_all()
        .map_err(|e| format!("fsync {} tmp: {}", label, e))?;
    drop(file);
    std::fs::rename(&tmp, floor_path).map_err(|e| format!("rename {}: {}", label, e))?;
    set_wallet_permissions(floor_path)?;
    sync_parent_dir(floor_path)
}

/// The next LM-OTS key index the wallet would sign with for `addr_index`: the
/// materialized address's BDS state when there is one (that is what
/// `reserve_next_auth` uses), else the index the address will be derived at,
/// raised to any pending skip.
fn current_wallet_ots_floor(wallet: &WalletFile, addr_index: u32) -> u32 {
    let next = wallet
        .addresses
        .iter()
        .find(|addr| addr.index == addr_index)
        .map(|addr| addr.bds.next_index)
        .or_else(|| wallet.ots_key_indices.get(&addr_index).copied())
        .unwrap_or(0);
    next.max(wallet.ots_skip_to.get(&addr_index).copied().unwrap_or(0))
}

/// Raise `addr_index`'s next LM-OTS key to at least `target`: through a
/// pending skip for a materialized address (its BDS state advances when it
/// next signs), or the index it will be derived at otherwise.
fn raise_ots_floor(wallet: &mut WalletFile, addr_index: u32, target: u32) {
    let map = if wallet.addresses.iter().any(|a| a.index == addr_index) {
        &mut wallet.ots_skip_to
    } else {
        &mut wallet.ots_key_indices
    };
    let entry = map.entry(addr_index).or_insert(0);
    *entry = (*entry).max(target);
}

/// After a restore, every address skips ahead a uniformly random number of
/// one-time keys in `LMS_RESTORE_SKIP_MIN..=LMS_RESTORE_SKIP_MAX` before it
/// signs again.
///
/// A restored copy cannot know how many keys a lost newer copy used since
/// the backup. Each address has `AUTH_TREE_SIZE` = 2^15 = 32,768 keys, and
/// spends one per input note it holds (a transfer's change goes to a fresh
/// address), so a copy uses few keys of any one address between backups: a
/// skip of at least 512 covers that with a wide margin. The random part
/// keeps two restores of the same backup from landing on the same keys. At
/// most 2,048 (1/16 of the tree) per restore keeps at least 16 restores'
/// worth of keys on every address, and advancing the BDS state that far
/// costs a few seconds, once.
const LMS_RESTORE_SKIP_MIN: u32 = 512;
const LMS_RESTORE_SKIP_MAX: u32 = 2048;

fn lms_restore_skip_from(random: u32) -> u32 {
    LMS_RESTORE_SKIP_MIN + random % (LMS_RESTORE_SKIP_MAX - LMS_RESTORE_SKIP_MIN + 1)
}

#[cfg(test)]
thread_local! {
    /// A fixed restore skip for tests (advancing a depth-15 BDS state by
    /// hundreds of keys is slow in debug builds).
    static TEST_LMS_RESTORE_SKIP: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

fn lms_restore_skip() -> u32 {
    #[cfg(test)]
    if let Some(n) = TEST_LMS_RESTORE_SKIP.with(|c| c.get()) {
        return n;
    }
    let r = random_felt();
    lms_restore_skip_from(u32::from_le_bytes([r[0], r[1], r[2], r[3]]))
}

/// Bring `wallet`'s LM-OTS state up to the highest of itself and `floors`
/// (each address's next key, and the address count), and when the wallet
/// looks restored skip every address ahead by `skip()` keys more. The
/// wallet is restored when the caller says so (`restored`: a copy without
/// its sidecar, a seed-only recovery, the missing-floor override) or when
/// it is behind any floor. Returns whether it was. Nothing is signed here:
/// the skips apply when an address next signs, and are saved with the
/// wallet (and its floors) by the next `save_wallet`.
fn apply_lms_floors(
    wallet: &mut WalletFile,
    floors: &[&WalletAuthFloor],
    mut restored: bool,
    skip: &mut dyn FnMut() -> u32,
) -> bool {
    let mut required: std::collections::BTreeMap<u32, u32> = std::collections::BTreeMap::new();
    for floor in floors {
        if floor.addr_counter > wallet.addr_counter {
            restored = true;
            wallet.addr_counter = floor.addr_counter;
        }
        for (&j, &next) in &floor.ots_key_indices {
            let entry = required.entry(j).or_insert(0);
            *entry = (*entry).max(next);
        }
    }
    if required
        .iter()
        .any(|(&j, &next)| current_wallet_ots_floor(wallet, j) < next)
    {
        restored = true;
    }
    let indices: std::collections::BTreeSet<u32> = (0..wallet.addr_counter)
        .chain(required.keys().copied())
        .collect();
    for j in indices {
        let current = current_wallet_ots_floor(wallet, j);
        let mut target = current.max(required.get(&j).copied().unwrap_or(0));
        if restored {
            target = target.saturating_add(skip()).min(AUTH_TREE_SIZE as u32);
        }
        if target > current {
            raise_ots_floor(wallet, j, target);
        }
    }
    restored
}

/// Set to `1` to load a wallet that has signed before but has no LMS floor
/// (neither its sidecar nor a host-wide one), after checking that the
/// wallet file is the latest copy. The wallet then skips keys as a restored
/// one does.
const ACCEPT_MISSING_LMS_FLOOR_ENV: &str = "TZEL_WALLET_ACCEPT_MISSING_LMS_FLOOR";

/// True when some address of `wallet` has already used a one-time key.
fn wallet_has_signed(wallet: &WalletFile) -> bool {
    wallet.addresses.iter().any(|addr| addr.bds.next_index > 0)
        || wallet.ots_key_indices.values().any(|next| *next > 0)
}

/// Every save writes the floor sidecar (and the host-wide floor), so a
/// wallet that has signed but has no floor at all was copied or restored
/// without it, most often from a backup onto another machine. If that copy
/// is stale, signing from it reuses LM-OTS one-time keys, and two signatures
/// under one such key let anyone forge a spend authorization. Refuse unless
/// the user confirms the copy is current.
fn refuse_signed_wallet_without_floor(
    path: &str,
    wallet: &WalletFile,
    has_sidecar: bool,
    has_host_floor: bool,
    bypass: bool,
) -> Result<(), String> {
    if has_sidecar || has_host_floor || !wallet_has_signed(wallet) {
        return Ok(());
    }
    let floor_path = wallet_auth_floor_path(path);
    if bypass {
        eprintln!(
            "tzel-wallet: warning — no LMS floor for this wallet at `{}`; continuing because \
             {}=1. The next save writes a new floor.",
            floor_path.display(),
            ACCEPT_MISSING_LMS_FLOOR_ENV,
        );
        return Ok(());
    }
    Err(format!(
        "this wallet has signed before but has no LMS floor sidecar of its own at `{}` (nor a \
         host-wide one), so the wallet may be a stale backup. Signing from a stale copy reuses \
         one-time keys and lets anyone forge a spend. If this wallet file is certainly the \
         latest copy, rerun with {}=1 once; the wallet then skips ahead in its one-time keys \
         and the next save writes a new floor.",
        floor_path.display(),
        ACCEPT_MISSING_LMS_FLOOR_ENV,
    ))
}

fn parse_auth_floor(
    data: &str,
    where_: &Path,
    fingerprint: &F,
) -> Result<Option<WalletAuthFloor>, String> {
    let floor: WalletAuthFloor = serde_json::from_str(data)
        .map_err(|e| format!("parse auth floor {}: {}", where_.display(), e))?;
    Ok((floor.wallet_fingerprint == *fingerprint).then_some(floor))
}

/// The wallet's own floor sidecar; `None` when there is none, or it is
/// another wallet's.
fn read_wallet_auth_floor(path: &str, fingerprint: &F) -> Result<Option<WalletAuthFloor>, String> {
    let floor_path = wallet_auth_floor_path(path);
    match std::fs::read_to_string(&floor_path) {
        Ok(data) => parse_auth_floor(&data, &floor_path, fingerprint),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        // Unreadable is not missing: a sidecar we cannot check must not
        // turn the rollback check off.
        Err(err) => Err(format!("read auth floor {}: {}", floor_path.display(), err)),
    }
}

/// Environment variable naming the directory of the host-wide LMS floors,
/// instead of `$XDG_STATE_HOME/tzel` (or `~/.local/state/tzel`).
const LMS_STATE_DIR_ENV: &str = "TZEL_WALLET_STATE_DIR";

#[cfg(test)]
thread_local! {
    /// Tests never touch the real home: the host-wide floor is off unless a
    /// test points it at a directory of its own.
    static TEST_HOST_FLOOR_DIR: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// The directory of the host-wide LMS floors: `$TZEL_WALLET_STATE_DIR`,
/// else `$XDG_STATE_HOME/tzel`, else `~/.local/state/tzel`. `None` when
/// none can be named (no home directory).
fn host_floor_dir() -> Option<PathBuf> {
    #[cfg(test)]
    {
        TEST_HOST_FLOOR_DIR.with(|dir| dir.borrow().clone())
    }
    #[cfg(not(test))]
    {
        let var = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty());
        if let Some(dir) = var(LMS_STATE_DIR_ENV) {
            return Some(PathBuf::from(dir));
        }
        if let Some(dir) = var("XDG_STATE_HOME").map(PathBuf::from) {
            if dir.is_absolute() {
                return Some(dir.join("tzel"));
            }
        }
        var("HOME").map(|home| {
            PathBuf::from(home)
                .join(".local")
                .join("state")
                .join("tzel")
        })
    }
}

/// The host-wide floor of the wallet with this fingerprint. Keyed by the
/// wallet, not its path, so it holds wherever a copy of the wallet is
/// loaded from on this host, and survives the wallet's directory (sidecar
/// included) being restored from a backup.
fn host_floor_path(fingerprint: &F) -> Option<PathBuf> {
    host_floor_dir().map(|dir| dir.join(format!("lms-floor-{}.json", hex::encode(fingerprint))))
}

fn read_host_auth_floor(fingerprint: &F) -> Result<Option<WalletAuthFloor>, String> {
    let Some(path) = host_floor_path(fingerprint) else {
        return Ok(None);
    };
    match std::fs::read_to_string(&path) {
        Ok(data) => parse_auth_floor(&data, &path, fingerprint)?
            .map(Some)
            .ok_or_else(|| {
                format!(
                    "host-wide LMS floor {} names another wallet",
                    path.display()
                )
            }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!(
            "read host-wide LMS floor {}: {} (set {} to move it)",
            path.display(),
            err,
            LMS_STATE_DIR_ENV
        )),
    }
}

/// The highest of two floors of one wallet.
fn merge_auth_floors(mut a: WalletAuthFloor, b: &WalletAuthFloor) -> WalletAuthFloor {
    a.addr_counter = a.addr_counter.max(b.addr_counter);
    for (&j, &next) in &b.ots_key_indices {
        let entry = a.ots_key_indices.entry(j).or_insert(0);
        *entry = (*entry).max(next);
    }
    a
}

/// Refuse the reserved one-time keys (`(address index, key index)`) that
/// the host-wide floor shows used: its next index for the address is above
/// the key's.
fn check_reserved_keys_against_floor(
    host: &WalletAuthFloor,
    reserved: &[(u32, u32)],
) -> Result<(), String> {
    for &(addr_index, key_index) in reserved {
        if let Some(&next) = host.ots_key_indices.get(&addr_index) {
            if next > key_index {
                return Err(format!(
                    "one-time key {} of address {} was already used by another copy of this \
                     wallet on this host (the host-wide floor is at {}): refusing to sign with \
                     it again. Nothing was proved or sent; rerun the command, which reloads the \
                     wallet past the used keys.",
                    key_index, addr_index, next
                ));
            }
        }
    }
    Ok(())
}

/// The host-wide floor directory, created (0700) if missing.
fn ensure_host_floor_dir(path: &Path) -> Result<(), String> {
    let dir = parent_dir_or_cwd(path);
    std::fs::create_dir_all(dir).map_err(|e| {
        format!(
            "create host-wide LMS floor directory {}: {} (set {} to move it)",
            dir.display(),
            e,
            LMS_STATE_DIR_ENV
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Exclusive lock (`flock`) on the host-wide floor of the wallet with this
/// fingerprint, held while the value lives: a separate `.lock` file, since
/// the floor itself is replaced by rename. Every read-merge-write of the
/// floor holds it, so two copies of a wallet saving at once cannot lower
/// it, and a copy checking its reserved keys sees every key the other has
/// persisted. `None` when there is no host-wide floor.
fn lock_host_auth_floor(fingerprint: &F) -> Result<Option<std::fs::File>, String> {
    let Some(path) = host_floor_path(fingerprint) else {
        return Ok(None);
    };
    ensure_host_floor_dir(&path)?;
    let lock_path = PathBuf::from(format!("{}.lock", path.display()));
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| format!("open {}: {}", lock_path.display(), e))?;
    file.lock()
        .map_err(|e| format!("lock {}: {}", lock_path.display(), e))?;
    Ok(Some(file))
}

/// Raise the host-wide floor to `floor`: it only ever grows, whichever copy
/// of the wallet saves.
#[cfg(test)]
fn save_host_auth_floor(floor: &WalletAuthFloor) -> Result<(), String> {
    let _lock = lock_host_auth_floor(&floor.wallet_fingerprint)?;
    save_host_auth_floor_locked(floor)
}

/// `save_host_auth_floor`, for a caller holding `lock_host_auth_floor`.
fn save_host_auth_floor_locked(floor: &WalletAuthFloor) -> Result<(), String> {
    let Some(path) = host_floor_path(&floor.wallet_fingerprint) else {
        return Ok(());
    };
    ensure_host_floor_dir(&path)?;
    let mut merged = match read_host_auth_floor(&floor.wallet_fingerprint)? {
        Some(existing) => merge_auth_floors(existing, floor),
        None => floor.clone(),
    };
    merged.host_id = None;
    write_auth_floor_file(&path, &merged, "host-wide LMS floor")
}

/// Durably create the private (0600) file `path` holding `data`, unless it
/// already exists: fsync a temporary file, link it into place (which never
/// replaces an existing file), then fsync the directory. Of two processes
/// creating it at once, one wins and the other keeps the winner's file.
fn write_private_file_once(path: &Path, data: &[u8], label: &str) -> Result<(), String> {
    let (tmp, mut file) = create_private_temp_file(path, label)?;
    let written = file
        .write_all(data)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write {}: {}", label, e));
    drop(file);
    let linked = written.and_then(|()| match std::fs::hard_link(&tmp, path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(format!("create {} {}: {}", label, path.display(), err)),
    });
    let _ = std::fs::remove_file(&tmp);
    linked?;
    sync_parent_dir(path)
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

/// Maximum bytes the wallet will read from any HTTP JSON response.
/// Bounds memory usage when fetching from an untrusted operator /
/// rollup node — without this cap, a malicious endpoint could return
/// a multi-GB body and OOM the wallet (especially the `tzel-detect`
/// daemon, which polls in a background loop). 64 MiB is well above
/// the largest legitimate feed page (which is bounded by the kernel's
/// `MAX_DAL_PAYLOAD_BYTES`) but small enough to prevent runaway
/// allocation.
const HTTP_JSON_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Refuse a note whose commitment is not the leaf at its index in the tree
/// the wallet proves against: the note record is wrong (a corrupted wallet,
/// or a scan fed bad data), and signing for it would spend a one-time key on
/// an operation that cannot be valid.
fn ensure_note_in_tree(snapshot: &zone::ZoneSnapshot, note: &Note) -> Result<(), String> {
    match snapshot.tree.leaves.get(note.index) {
        Some(leaf) if *leaf == note.cm => Ok(()),
        Some(leaf) => Err(format!(
            "note at tree index {} has commitment {} but the zone's tree holds {} there; \
             refusing to sign for it",
            note.index,
            short(&note.cm),
            short(leaf)
        )),
        None => Err(format!(
            "note at tree index {} is outside the zone's tree of {} leaves; refusing to sign for it",
            note.index,
            snapshot.tree.leaves.len()
        )),
    }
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
    profile.check_transport(insecure_http_override())?;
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
    profile.check_transport(insecure_http_override())?;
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

// ═══════════════════════════════════════════════════════════════════════
// Proving configuration
// ═══════════════════════════════════════════════════════════════════════

struct ProveConfig {
    reprove_bin: String,
    /// When set, the CLI delegates proof generation to an HTTP
    /// proving-service (POST /v1/jobs + long-poll) instead of spawning
    /// `reprove` as a subprocess. See [`generate_proof_via_service`] for
    /// what the service is trusted with.
    proving_service_url: Option<String>,
}

/// The statement a proof must be of: the wallet builds it from the
/// operation it is about to submit (its circuit, input count and sighash,
/// which binds every public output), before asking for the proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ExpectedStatement {
    circuit: CircuitKind,
    n_inputs: usize,
    sighash: F,
}

impl ProveConfig {
    /// Prove `args` for `circuit`, then check the proof locally against
    /// `expected` before the wallet uses it, wherever it came from.
    fn make_proof(
        &self,
        circuit: &str,
        args: &[String],
        expected: &ExpectedStatement,
    ) -> Result<Proof, String> {
        let kind = circuit_kind(circuit)?;
        if kind != expected.circuit {
            return Err(format!(
                "internal error: proving {} for a {} statement",
                circuit,
                expected.circuit.name()
            ));
        }
        let bundle = if let Some(url) = &self.proving_service_url {
            generate_proof_via_service(url, circuit, args)?
        } else {
            generate_proof(&self.reprove_bin, circuit, args)?
        };
        verify_proof_bundle(&bundle, expected)?;
        Ok(Proof::Stark {
            proof_bytes: bundle.proof_bytes,
            output_preimage: bundle.output_preimage,
        })
    }
}

/// The circuit of a `run_*` program name.
fn circuit_kind(circuit: &str) -> Result<CircuitKind, String> {
    CircuitKind::from_executable_path(Path::new(&format!("{}.executable.json", circuit)))
}

/// Check a proof bundle before the wallet publishes it: its output preimage
/// must name the pinned program hash of the expected circuit (the canonical
/// leanVM hashes compiled into the wallet, never ones a service reports),
/// state exactly the expected statement (kind, input count and sighash over
/// the public outputs the wallet computed), and the proof must verify. A
/// prover, local or remote, can therefore not make the wallet publish an
/// invalid proof, or a proof of another transaction.
fn verify_proof_bundle(
    bundle: &VerifyProofBundle,
    expected: &ExpectedStatement,
) -> Result<(), String> {
    let hashes = tzel_verifier::leanvm_program_hashes();
    validate_single_task_program_hash(
        &bundle.output_preimage,
        expected.circuit.expected_program_hash(&hashes),
    )
    .map_err(|e| {
        format!(
            "the proof is not of the {} program: {}",
            expected.circuit.name(),
            e
        )
    })?;
    let statement = tzel_verifier::statement_of_preimage(&bundle.output_preimage)
        .map_err(|e| format!("the proof states no TzEL statement: {}", e))?;
    let expected_kind = match expected.circuit {
        CircuitKind::Shield => statement_hashes::kind::SHIELD,
        CircuitKind::Transfer => statement_hashes::kind::TRANSFER,
        CircuitKind::Unshield => statement_hashes::kind::UNSHIELD,
    };
    if statement.kind != expected_kind
        || statement.n_inputs != expected.n_inputs
        || statement.sighash != expected.sighash
    {
        return Err(format!(
            "the proof is of another statement than the one the wallet asked for \
             ({} with {} inputs, sighash {}; expected {} with {} inputs, sighash {}): refusing it",
            statement.kind,
            statement.n_inputs,
            short(&statement.sighash),
            expected_kind,
            expected.n_inputs,
            short(&expected.sighash),
        ));
    }
    bundle
        .verify()
        .map_err(|e| format!("the proof does not verify: {}", e))
}

// ═══════════════════════════════════════════════════════════════════════
// tzel-wallet CLI
// ═══════════════════════════════════════════════════════════════════════

#[derive(Parser)]
#[command(name = "tzel-wallet", about = "TzEL CLI wallet for a Tezos X zone")]
struct UserCli {
    /// The wallet file. Its one-time (LM-OTS) key positions are also
    /// recorded in `<wallet>.xmss-floor` and in a host-wide floor under
    /// `$TZEL_WALLET_STATE_DIR` (default `$XDG_STATE_HOME/tzel`, else
    /// `~/.local/state/tzel`). A wallet behind either, or copied without its
    /// sidecar, skips ahead 512 to 2048 keys on every address before it
    /// signs again, so a restored backup never reuses a one-time key.
    #[arg(short, long, default_value = "wallet.json")]
    wallet: String,

    /// Path to the reprove binary.
    #[arg(long, default_value = "reprove")]
    reprove_bin: String,

    /// Emit user-facing output as structured JSON on stdout instead of
    /// human-readable text. Human progress messages go to stderr.
    ///
    /// Schema: `{"schema_version":1,"command":"<subcommand>","result":{...}}`.
    #[arg(long, global = true)]
    json: bool,

    /// HTTP endpoint of a tzel proving-service. When set, every command
    /// that needs a STARK proof delegates to the service instead of
    /// spawning the local `reprove` binary. Must be https or loopback
    /// (unless --insecure-http).
    ///
    /// Trust: the service sees the whole witness (the spent notes, their
    /// values and assets, nullifier keys, one-time signatures, recipients
    /// and amounts), so it learns everything about the transaction. It
    /// cannot make the wallet publish an invalid or different
    /// transaction: the returned proof is checked locally against the
    /// pinned program hash and the statement the wallet built, and
    /// verified, before it is used.
    ///
    /// The API contract is the reprove service's (services/tzel).
    #[arg(long, global = true)]
    proving_service_url: Option<String>,

    /// FOR LOCAL TESTING ONLY: accept plain `http://` URLs to non-loopback
    /// hosts (zone node, state node, DAL node, L1 node, proving service).
    /// Without it every such URL must be `https://` or a loopback address
    /// (`localhost`, `127.0.0.0/8`, `::1`).
    #[arg(long, global = true)]
    insecure_http: bool,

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

/// `--insecure-http`: accept plain http to non-loopback hosts for this run.
static INSECURE_HTTP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn insecure_http_override() -> bool {
    INSECURE_HTTP.load(std::sync::atomic::Ordering::Relaxed)
}

fn set_insecure_http_override(v: bool) {
    INSECURE_HTTP.store(v, std::sync::atomic::Ordering::Relaxed);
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

mod token_cmds;
use token_cmds::*;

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
    /// Sync notes, spends (from the zone's receipts) and deposit pools from
    /// the zone's state. Spent notes are archived, not deleted.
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
    /// Rebuild the wallet's notes from the zone: reset the sync cursor to
    /// note 0 and sync again. Spends are read from the zone's receipts, so a
    /// node that lied about them can only hide notes: the wallet archives
    /// spent notes instead of deleting them, and a rescan against a node you
    /// trust restores every archived note its receipts show unspent (and
    /// archives active notes they show spent). If the rescan yields before
    /// the end, rerun `sync` to finish it.
    Rescan {
        /// As for `sync`.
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
        /// Amount in mutez (1 tez = 1_000_000 mutez). Tokens are deposited
        /// with `deposit-token`.
        #[arg(long)]
        amount: u64,
        /// Top up a pool this wallet already has instead of making a new
        /// one: e.g. the tez that pays the fees of a token pool's shield.
        #[arg(long)]
        pubkey_hash: Option<String>,
    },
    /// Prepare a deposit of an ERC-20 or FA2 token into a fresh pool, like
    /// `deposit`. Prints the calls to sign and send: an ERC-20 `approve` and
    /// the ERC-20 vault's `deposit` (`cast send`), or an FA2
    /// `update_operators` and the FA2 vault's `deposit` (`octez-client`);
    /// plus a tez deposit into the same pool, which pays the shield's fees
    /// (fees are always tez). The vault credits `floor(amount / 10^k)` units
    /// and refunds the rest.
    DepositToken {
        /// The asset: a name given to `token add`, or `<token>;k=<k>`.
        #[arg(long)]
        token: String,
        /// Amount in base units of the token (the smallest unit).
        #[arg(long, required_unless_present = "tokens", conflicts_with = "tokens")]
        amount: Option<String>,
        /// Amount in tokens, with a decimal point (needs the token's
        /// --decimals, from `token add`).
        #[arg(long)]
        tokens: Option<String>,
        /// Tez, in mutez, deposited into the same pool for the shield's
        /// fees. Defaults to the current fee quote plus the producer fee;
        /// 0 to skip (top up later with `deposit --pubkey-hash`).
        #[arg(long)]
        fee_deposit: Option<u64>,
        /// FA2 only: the tz1/tz2/tz3 account the tokens come from, which
        /// signs the calls.
        #[arg(long)]
        source: Option<String>,
    },
    /// Manage the token assets (ERC-20 and FA2) this wallet tracks.
    Token {
        #[command(subcommand)]
        cmd: UserTokenCmd,
    },
    /// List the claims the zone holds for the recipients of this wallet's
    /// token unshields (and for --recipient), which the token's vault pays.
    Claims {
        /// Also look up this recipient (`tezos:…` or `ethereum:0x…`), for
        /// every token asset of its runtime the wallet knows. Repeatable.
        #[arg(long)]
        recipient: Vec<String>,
    },
    /// Prepare the vault call that pays a claim to its recipient. Anyone may
    /// send it. With --to, the call that pays it to another address, which
    /// only the recipient may send.
    Claim {
        /// The asset: a name given to `token add`, `<token>;k=<k>`, or a hex
        /// asset_id the zone has registered.
        #[arg(long)]
        token: String,
        /// The recipient of the claim, as the unshield named it.
        #[arg(long)]
        recipient: String,
        /// Pay the claim to this address instead (`claimTo` on the ERC-20
        /// vault, `%claim_to` on the FA2 vault), for a recipient the token
        /// refuses to pay. Only the recipient can send that call: the vault
        /// pays the claim of the call's sender.
        #[arg(long)]
        to: Option<String>,
        /// FA2 only: the account (alias or address) `octez-client` sends
        /// from. With --to, the recipient (the default).
        #[arg(long)]
        source: Option<String>,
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
        /// Recipient note value. Defaults to the pool balance minus the
        /// burned fee and the producer fee (the whole pool is drained).
        /// Pool balance must be at least `amount + fee + producer_fee`. The
        /// fee is printed before proving; a tez shield whose fees exceed
        /// 10% of what it draws is refused without --allow-high-fee-share.
        #[arg(long)]
        amount: Option<u64>,
        /// Asset to shield. Defaults to tez. A token (a name given to
        /// `token add`, `<token>;k=<k>`, or a hex asset_id) drains the
        /// token's pool; its fees come from the tez pool at the same
        /// pubkey_hash. --amount is then in units of the asset.
        #[arg(long)]
        asset: Option<String>,
        /// Pay a burned fee above the profile's max_fee_mutez.
        #[arg(long)]
        allow_fee_above_max: bool,
        /// Shield even when the fees take more than 10% of the draw.
        #[arg(long)]
        allow_high_fee_share: bool,
        #[command(flatten)]
        forced: ForcedArgs,
    },
    /// Send shielded funds to another payment address.
    Send {
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: u64,
        /// Burned fee in mutez; defaults to the profile's quote. Must cover
        /// the current worst-case required fee.
        #[arg(long)]
        fee: Option<u64>,
        /// Pay a burned fee above the profile's max_fee_mutez.
        #[arg(long)]
        allow_fee_above_max: bool,
        #[arg(long)]
        memo: Option<String>,
        /// Asset the recipient receives. Defaults to tez. A token (a name
        /// given to `token add`, `<token>;k=<k>`, or a hex asset_id) is
        /// sent in units of the asset; the wallet picks notes of the token
        /// for the amount and tez notes for the fee and producer fee
        /// (always tez).
        #[arg(long)]
        asset: Option<String>,
        #[command(flatten)]
        forced: ForcedArgs,
    },
    /// List the pending spends (submitted operations not yet seen applied),
    /// or give one up so its notes are selectable again. `sync` gives a
    /// pending spend up by itself once the zone can no longer apply it;
    /// this is for doing so sooner. Run `sync` first: a spend it confirms is
    /// not pending any more.
    AbandonPending {
        /// The pending spend to give up, by its number in the listing.
        index: Option<usize>,
        /// Give up every pending spend.
        #[arg(long, conflicts_with = "index")]
        all: bool,
        /// Confirm. If the operation is applied after all, the notes it
        /// spends are archived by the next sync, and a new spend of them is
        /// refused by the zone (or the old one is, whichever comes second).
        #[arg(long)]
        yes: bool,
    },
    /// Unshield private notes to a public account of the zone.
    Unshield {
        #[arg(long)]
        amount: u64,
        /// Burned fee in mutez; defaults to the profile's quote. Must cover
        /// the current worst-case required fee.
        #[arg(long)]
        fee: Option<u64>,
        /// Pay a burned fee above the profile's max_fee_mutez.
        #[arg(long)]
        allow_fee_above_max: bool,
        /// The recipient: `tezos:<tz1|tz2|tz3>` or
        /// `ethereum:0x<40 hex>` (a mixed-case one must carry a valid
        /// EIP-55 checksum); a bare Tezos or `0x` address is qualified.
        /// Recipients the zone refuses to pay (KT1, tz4, precompile and
        /// system addresses) are refused.
        #[arg(long)]
        recipient: String,
        /// Asset to exit. Defaults to tez. A token (a name given to `token
        /// add`, `<token>;k=<k>`, or a hex asset_id) is unshielded in units
        /// of the asset to a recipient of its home runtime (`ethereum:` for
        /// an ERC-20, `tezos:` for an FA2): the zone leaves a claim that the
        /// token's vault pays (`claims`, `claim`). The fees are paid in tez.
        #[arg(long)]
        asset: Option<String>,
        #[command(flatten)]
        forced: ForcedArgs,
    },
    /// Export detection material for delegated scanning.
    ExportDetect {
        /// File to write (never the wallet file or its sidecars). Prints
        /// to stdout when omitted.
        #[arg(long)]
        out: Option<String>,
        /// Overwrite --out if it exists.
        #[arg(long)]
        force: bool,
    },
    /// Export viewing material for delegated scanning and note validation.
    ExportView {
        /// File to write (never the wallet file or its sidecars). Prints
        /// to stdout when omitted.
        #[arg(long)]
        out: Option<String>,
        /// Overwrite --out if it exists.
        #[arg(long)]
        force: bool,
    },
    /// Export outgoing viewing material for sent-output recovery.
    ExportOutgoing {
        /// File to write (never the wallet file or its sidecars). Prints
        /// to stdout when omitted.
        #[arg(long)]
        out: Option<String>,
        /// Overwrite --out if it exists.
        #[arg(long)]
        force: bool,
    },
    /// Manage a watch-only detection or viewing wallet.
    Watch {
        #[command(subcommand)]
        cmd: UserWatchCmd,
    },
}

/// Forcing an operation through the L1 delayed inbox, when the sequencer
/// censors it.
#[derive(clap::Args, Clone, Debug, Default)]
struct ForcedArgs {
    /// Force the operation through the rollup's L1 delayed bridge instead
    /// of sending it to the sequencer: for a user the sequencer censors.
    /// The wallet proves and aggregates it (a batch of one), publishes its
    /// payload on the DAL, and prints the `octez-client transfer` (1 tez,
    /// burned) that forces it; it signs nothing else on L1. Send that call
    /// once the DAL slots are attested and within 2,000 L1 levels of their
    /// publication.
    #[arg(long = "force-l1")]
    force_l1: bool,
    /// With --force-l1: the delayed transaction bridge (KT1) of the zone's
    /// rollup.
    #[arg(long, env = "TZEL_DELAYED_BRIDGE")]
    delayed_bridge: Option<String>,
    /// With --force-l1: the zone's smart rollup address (sr1).
    #[arg(long, env = "TZEL_ROLLUP_ADDRESS")]
    rollup_address: Option<String>,
}

impl ForcedArgs {
    fn route(&self) -> Result<Route, String> {
        if !self.force_l1 {
            return Ok(Route::Sequencer);
        }
        let (Some(bridge), Some(rollup)) = (&self.delayed_bridge, &self.rollup_address) else {
            return Err(
                "--force-l1 needs --delayed-bridge <KT1> and --rollup-address <sr1> (or \
                 TZEL_DELAYED_BRIDGE and TZEL_ROLLUP_ADDRESS)"
                    .into(),
            );
        };
        // Checked now, before any key is used.
        zone::forced_call(&[], bridge, rollup)?;
        Ok(Route::Forced {
            bridge: bridge.clone(),
            rollup: rollup.clone(),
        })
    }
}

/// How an operation is proved, and where it goes.
struct OpContext<'a> {
    prove: &'a ProveConfig,
    route: Route,
}

/// Where an operation goes.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Route {
    /// To the sequencer, with `tzel_sendRawOperation`.
    Sequencer,
    /// Through the rollup's L1 delayed bridge `bridge` to rollup `rollup`.
    Forced { bridge: String, rollup: String },
}

impl Route {
    /// What was done with the operation, for the summary line.
    const fn done(&self) -> &'static str {
        match self {
            Self::Sequencer => "Submitted",
            Self::Forced { .. } => "Prepared (to force through L1, not sent)",
        }
    }
}

#[derive(Subcommand)]
enum UserTokenCmd {
    /// Track a token asset: a token and its exponent k. The asset counts
    /// units of 10^k base units; a different k is a different asset.
    Add {
        /// `ethereum:0x<address>` (ERC-20) or `tezos:<KT1>#<token_id>` (FA2);
        /// a bare `0x…` or `KT1…#<id>` is qualified.
        #[arg(long)]
        token: String,
        /// The exponent, 0 to 57. Defaults to the recommendation from
        /// --decimals: max(0, decimals - 6).
        #[arg(long)]
        k: Option<u8>,
        /// The token's decimals, for the recommended k and for amounts in
        /// tokens.
        #[arg(long)]
        decimals: Option<u8>,
        /// A name to use for the asset in other commands.
        #[arg(long)]
        name: Option<String>,
    },
    /// List the tracked token assets, and the zone's registered ones when a
    /// profile is configured.
    List,
    /// Prepare the vault call that registers an asset. Optional: a deposit
    /// registers its asset too.
    Register {
        /// A name given to `token add`, or `<token>;k=<k>`.
        #[arg(long)]
        token: String,
        /// FA2 only: the account (alias or address) `octez-client` sends from.
        #[arg(long)]
        source: Option<String>,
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
#[allow(clippy::large_enum_variant)]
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
        /// Burned fee offered, in percent of the current worst-case required
        /// fee (100 to 300).
        #[arg(long, default_value_t = 150)]
        fee_margin_percent: u32,
        /// Largest burned fee, in mutez, the wallet pays without
        /// `--allow-fee-above-max`. The fee follows the base fee the node
        /// reports; the default (1 tez) is about 30 times the fee at a base
        /// fee of 1 gwei.
        #[arg(long, default_value_t = zone::DEFAULT_MAX_FEE_MUTEZ)]
        max_fee_mutez: u64,
        /// FOR LOCAL TESTING ONLY: save the profile with plain `http://`
        /// URLs to non-loopback hosts allowed for every later command.
        #[arg(long)]
        allow_insecure_http: bool,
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
        /// The zone's auth_domain (64 hex chars), from a source you trust:
        /// deposits and shields are refused when the node reports another.
        /// Without it, the one the node reports now is pinned.
        #[arg(long)]
        auth_domain: Option<String>,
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
    /// Address to listen on. Requests must carry the bearer token of
    /// `<wallet>.api-token` (made on first start, mode 0600); on a loopback
    /// address they must also name a loopback host (`127.0.0.1`, `::1` or
    /// `localhost`), which keeps web pages from reaching the service through
    /// DNS rebinding.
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

/// How the detection service authenticates a request: the bearer token,
/// and whether the Host must be a loopback name (a loopback bind).
#[derive(Clone)]
struct DetectServiceAuth {
    token: std::sync::Arc<String>,
    loopback_only: bool,
}

/// The file of the detection service's API token: next to its wallet.
fn detect_service_token_path(wallet: &str) -> PathBuf {
    PathBuf::from(format!("{}.api-token", wallet_sidecar_base(wallet)))
}

/// The detection service's bearer token: read from `path`, or made there
/// (32 random bytes, hex, mode 0600) on first start. A token file others
/// can read is refused.
fn load_or_create_detect_service_token(path: &Path) -> Result<String, String> {
    if !path.exists() {
        let token = hex::encode(random_felt());
        write_private_file_once(path, token.as_bytes(), "detection service API token")?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|e| format!("read API token {}: {}", path.display(), e))?
            .permissions()
            .mode()
            & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "API token {} is readable by others (mode {:o}); chmod 600 it, or delete it \
                 to make a new one",
                path.display(),
                mode
            ));
        }
    }
    let token = std::fs::read_to_string(path)
        .map_err(|e| format!("read API token {}: {}", path.display(), e))?
        .trim()
        .to_string();
    if token.len() < 32 || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!(
            "API token {} is malformed (delete it to make a new one)",
            path.display()
        ));
    }
    Ok(token)
}

/// Whether every address `bind` names is a loopback one. A name that
/// cannot be resolved counts as not loopback (the bind fails anyway).
fn bind_is_loopback(bind: &str) -> bool {
    use std::net::ToSocketAddrs;
    match bind.to_socket_addrs() {
        Ok(addrs) => {
            let addrs: Vec<_> = addrs.collect();
            !addrs.is_empty() && addrs.iter().all(|a| a.ip().is_loopback())
        }
        Err(_) => false,
    }
}

/// Whether the authority `host` (a Host header: a name or address, with an
/// optional port) names this machine's loopback: `127.0.0.1`, `[::1]` or
/// `localhost`.
fn host_is_loopback(host: &str) -> bool {
    let name = if let Some(rest) = host.strip_prefix('[') {
        match rest.split_once(']') {
            Some((addr, port)) if port.is_empty() || is_port_suffix(port) => addr,
            _ => return false,
        }
    } else {
        match host.rsplit_once(':') {
            Some((name, port)) if is_port_suffix(&format!(":{port}")) => name,
            Some(_) => return false,
            None => host,
        }
    };
    name == "127.0.0.1" || name == "::1" || name.eq_ignore_ascii_case("localhost")
}

fn is_port_suffix(s: &str) -> bool {
    s.strip_prefix(':')
        .is_some_and(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Equality of two byte strings in time that depends on their lengths
/// only, not on where they differ.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// Why the detection service refuses a request with these headers, if it
/// does: a non-loopback Host on a loopback bind (403), or a missing or
/// wrong bearer token (401). `/healthz` needs no token.
fn detect_service_refusal(
    auth: &DetectServiceAuth,
    path: &str,
    host: Option<&str>,
    authorization: Option<&str>,
) -> Option<(axum::http::StatusCode, &'static str)> {
    use axum::http::StatusCode;
    if auth.loopback_only && !host.is_some_and(host_is_loopback) {
        return Some((StatusCode::FORBIDDEN, "host not allowed"));
    }
    if path == "/healthz" {
        return None;
    }
    let presented = authorization
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim);
    match presented {
        Some(t) if constant_time_eq(t.as_bytes(), auth.token.as_bytes()) => None,
        _ => Some((StatusCode::UNAUTHORIZED, "missing or wrong bearer token")),
    }
}

async fn detect_service_authenticate(
    axum::extract::State(auth): axum::extract::State<DetectServiceAuth>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    // Decided before the await: a borrow of the request (whose body is not
    // `Sync`) must not live across it.
    let refusal = {
        let headers = request.headers();
        let header =
            |name: axum::http::header::HeaderName| headers.get(name).and_then(|v| v.to_str().ok());
        // HTTP/2 names the host in the URI's authority, HTTP/1.1 in Host.
        let host = request
            .uri()
            .authority()
            .map(|a| a.as_str())
            .or_else(|| header(axum::http::header::HOST));
        detect_service_refusal(
            &auth,
            request.uri().path(),
            host,
            header(axum::http::header::AUTHORIZATION),
        )
    };
    if let Some((status, why)) = refusal {
        return (status, why).into_response();
    }
    next.run(request).await
}

/// The detection service's routes, behind its authentication.
fn detect_service_router(state: DetectServiceState, auth: DetectServiceAuth) -> axum::Router {
    axum::Router::new()
        .route("/healthz", axum::routing::get(detect_service_healthz))
        .route("/v1/status", axum::routing::get(detect_service_get_status))
        .route("/v1/sync", axum::routing::post(detect_service_post_sync))
        .with_state(state)
        .layer(axum::middleware::from_fn_with_state(
            auth,
            detect_service_authenticate,
        ))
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

    let token_path = detect_service_token_path(&cli.wallet);
    let token = load_or_create_detect_service_token(&token_path)?;
    eprintln!(
        "tzel-detect: API requests need `Authorization: Bearer <token>`, the token in {}",
        token_path.display()
    );
    let loopback_only = bind_is_loopback(&cli.bind);
    if !loopback_only {
        eprintln!(
            "tzel-detect: warning — listening on a non-loopback address ({}): anyone who can \
             reach it and holds the token sees this wallet's incoming notes, over plain HTTP. \
             Prefer 127.0.0.1 behind a TLS proxy.",
            cli.bind
        );
    }
    let app = detect_service_router(
        state,
        DetectServiceAuth {
            token: std::sync::Arc::new(token),
            loopback_only,
        },
    );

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
        | UserCmd::Rescan { .. }
        | UserCmd::Deposit { .. }
        | UserCmd::DepositToken { .. }
        | UserCmd::RecoverDeposits { .. }
        | UserCmd::Shield { .. }
        | UserCmd::Send { .. }
        | UserCmd::Unshield { .. }
        | UserCmd::AbandonPending { .. } => Some(acquire_wallet_lock(&cli.wallet)?),
        UserCmd::Profile { .. }
        | UserCmd::Balance
        | UserCmd::Addresses
        | UserCmd::Check
        | UserCmd::CheckNetwork
        | UserCmd::ExportDetect { .. }
        | UserCmd::ExportView { .. }
        | UserCmd::ExportOutgoing { .. }
        | UserCmd::Claims { .. }
        | UserCmd::Claim { .. } => None,
        UserCmd::Token { cmd } => match cmd {
            UserTokenCmd::Add { .. } => Some(acquire_wallet_lock(&cli.wallet)?),
            UserTokenCmd::List | UserTokenCmd::Register { .. } => None,
        },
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
    set_insecure_http_override(cli.insecure_http);

    let pc = ProveConfig {
        reprove_bin: cli.reprove_bin,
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
        UserCmd::Rescan { .. } => "rescan",
        UserCmd::Balance => "balance",
        UserCmd::Check => "check",
        UserCmd::CheckNetwork => "check-network",
        UserCmd::Deposit { .. } => "deposit",
        UserCmd::DepositToken { .. } => "deposit-token",
        UserCmd::Token { .. } => "token",
        UserCmd::Claims { .. } => "claims",
        UserCmd::Claim { .. } => "claim",
        UserCmd::RecoverDeposits { .. } => "recover-deposits",
        UserCmd::Shield { .. } => "shield",
        UserCmd::Send { .. } => "send",
        UserCmd::Unshield { .. } => "unshield",
        UserCmd::AbandonPending { .. } => "abandon-pending",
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
        UserCmd::Rescan { checkpoint_every } => {
            let profile = load_required_network_profile(&cli.wallet)?;
            cmd_rescan(&cli.wallet, &profile, checkpoint_every as usize)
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
        UserCmd::Deposit {
            amount,
            pubkey_hash,
        } => {
            let profile = load_required_network_profile(&cli.wallet)?;
            match pubkey_hash {
                None => cmd_deposit(&cli.wallet, &profile, amount),
                Some(pkh) => cmd_deposit_top_up(&cli.wallet, &profile, &pkh, amount),
            }
        }
        UserCmd::DepositToken {
            token,
            amount,
            tokens,
            fee_deposit,
            source,
        } => {
            let profile = load_required_network_profile(&cli.wallet)?;
            let amount = match (amount, tokens) {
                (Some(a), _) => TokenAmount::Base(a),
                (None, Some(t)) => TokenAmount::Tokens(t),
                (None, None) => return Err("pass --amount or --tokens".into()),
            };
            cmd_deposit_token(
                &cli.wallet,
                &profile,
                &token,
                amount,
                fee_deposit,
                source.as_deref(),
            )
        }
        UserCmd::Token { cmd } => run_user_token(&cli.wallet, cmd),
        UserCmd::Claims { recipient } => {
            let profile = load_required_network_profile(&cli.wallet)?;
            cmd_claims(&cli.wallet, &profile, &recipient)
        }
        UserCmd::Claim {
            token,
            recipient,
            to,
            source,
        } => {
            let profile = load_required_network_profile(&cli.wallet)?;
            cmd_claim(
                &cli.wallet,
                &profile,
                &token,
                &recipient,
                to.as_deref(),
                source.as_deref(),
            )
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
            allow_fee_above_max,
            allow_high_fee_share,
            forced,
        } => {
            let route = forced.route()?;
            let profile = load_required_network_profile(&cli.wallet)?;
            let asset_id = match asset {
                None => ASSET_TEZ,
                Some(ref value) => resolve_asset_arg(&cli.wallet, value)?,
            };
            let fee = FeeChoice {
                requested: None,
                allow_above_max: allow_fee_above_max,
                allow_high_share: allow_high_fee_share,
            };
            cmd_shield(
                &cli.wallet,
                &profile,
                &pubkey_hash,
                amount,
                asset_id,
                fee,
                &OpContext { prove: &pc, route },
            )
        }
        UserCmd::Send {
            to,
            amount,
            fee,
            allow_fee_above_max,
            memo,
            asset,
            forced,
        } => {
            let route = forced.route()?;
            let profile = load_required_network_profile(&cli.wallet)?;
            let asset_id = match asset {
                None => ASSET_TEZ,
                Some(ref value) => resolve_asset_arg(&cli.wallet, value)?,
            };
            let fee = FeeChoice {
                requested: fee,
                allow_above_max: allow_fee_above_max,
                allow_high_share: false,
            };
            cmd_send(
                &cli.wallet,
                &profile,
                &to,
                amount,
                fee,
                memo,
                asset_id,
                &OpContext { prove: &pc, route },
            )
        }
        UserCmd::AbandonPending { index, all, yes } => {
            cmd_abandon_pending(&cli.wallet, index, all, yes)
        }
        UserCmd::Unshield {
            amount,
            fee,
            allow_fee_above_max,
            recipient,
            asset,
            forced,
        } => {
            let route = forced.route()?;
            let profile = load_required_network_profile(&cli.wallet)?;
            let asset_id = match asset {
                None => ASSET_TEZ,
                Some(ref value) => resolve_asset_arg(&cli.wallet, value)?,
            };
            let fee = FeeChoice {
                requested: fee,
                allow_above_max: allow_fee_above_max,
                allow_high_share: false,
            };
            cmd_unshield_zone(
                &cli.wallet,
                &profile,
                amount,
                fee,
                &recipient,
                asset_id,
                &OpContext { prove: &pc, route },
            )
        }
        UserCmd::ExportDetect { out, force } => {
            cmd_export_detect(&cli.wallet, out.as_deref(), force)
        }
        UserCmd::ExportView { out, force } => cmd_export_view(&cli.wallet, out.as_deref(), force),
        UserCmd::ExportOutgoing { out, force } => {
            cmd_export_outgoing(&cli.wallet, out.as_deref(), force)
        }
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
            max_fee_mutez,
            allow_insecure_http,
            dal_node_url,
            dal_slot,
            dal_source_alias,
            octez_node_endpoint,
            octez_client_dir,
            octez_protocol,
            octez_client_bin,
            auth_domain,
            force,
        } => {
            if path.exists() && !force {
                return Err(format!(
                    "{} already exists; pass --force to overwrite it",
                    path.display()
                ));
            }
            let auth_domain = auth_domain
                .as_deref()
                .map(parse_auth_domain_hex)
                .transpose()?;
            // A profile overwritten without --auth-domain keeps its pin.
            let previous_pin = load_network_profile(&path).ok().and_then(|p| p.auth_domain);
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
                max_fee_mutez,
                allow_insecure_http,
                dal,
                auth_domain: auth_domain.or(previous_pin),
            };
            let mut profile = profile;
            if profile.auth_domain.is_none() {
                profile.validate()?;
                profile.check_transport(insecure_http_override())?;
                let zone = zone::zone_state(&profile);
                match zone.head().and_then(|block| zone.auth_domain(block)) {
                    Ok(reported) => {
                        eprintln!(
                            "Pinned the zone's auth_domain {} as the node reports it (trust on \
                             first use): deposits and shields are refused when a node reports \
                             another. Check it against a source you trust, or pin it with \
                             --auth-domain.",
                            hex::encode(reported)
                        );
                        profile.auth_domain = Some(reported);
                    }
                    Err(e) => eprintln!(
                        "auth_domain not pinned (could not read it from the node: {}): the \
                         first deposit or shield pins the one the node reports then (trust on \
                         first use), or rerun with --auth-domain.",
                        e
                    ),
                }
            }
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

/// Parse an `--auth-domain`: 64 hex chars, with or without `0x`.
fn parse_auth_domain_hex(value: &str) -> Result<F, String> {
    let value = value.trim();
    let body = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if body.len() != 64 || !body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "--auth-domain must be 64 hex chars; got {:?}",
            value
        ));
    }
    let mut out = ZERO;
    hex::decode_to_slice(body, &mut out).map_err(|e| format!("invalid auth_domain: {}", e))?;
    Ok(out)
}

/// The zone's auth_domain at `block`, checked against the profile's pin:
/// a deposit pool's key, and so the deposit's funds, are bound to it, and a
/// node that reports another would have them deposited where no shield
/// can reach them. Refused on a mismatch. A profile without a pin (one made
/// before pins) gets the reported one pinned, saved to the wallet's profile
/// file, and the wallet says so (trust on first use).
fn checked_auth_domain(
    wallet_path: &str,
    profile: &ZoneProfile,
    zone: &impl zone::ZoneState,
    block: u64,
) -> Result<F, String> {
    let reported = zone.auth_domain(block)?;
    let mismatch = |pinned: &F| {
        format!(
            "the node reports auth_domain {}, but this wallet's profile pins {}: refusing, as \
             a deposit or shield bound to another auth_domain cannot be shielded in this zone. \
             Check the node at {}; if the zone's auth_domain really is the new one, pin it with \
             `tzel-wallet profile init --force --auth-domain <hex> ...`",
            hex::encode(reported),
            hex::encode(pinned),
            profile.rpc_url
        )
    };
    if let Some(pinned) = &profile.auth_domain {
        return if *pinned == reported {
            Ok(reported)
        } else {
            Err(mismatch(pinned))
        };
    }
    let profile_path = default_network_profile_path(wallet_path);
    let where_ = match load_network_profile(&profile_path) {
        Ok(saved) => match saved.auth_domain {
            Some(pinned) if pinned != reported => return Err(mismatch(&pinned)),
            Some(_) => "already pinned in the saved profile".to_string(),
            None => {
                let mut saved = saved;
                saved.auth_domain = Some(reported);
                save_network_profile(&profile_path, &saved)?;
                format!("pinned it in {}", profile_path.display())
            }
        },
        Err(_) => "could not pin it: no saved profile".to_string(),
    };
    eprintln!(
        "tzel-wallet: this profile had no pinned auth_domain; trusting the node's {} on first use \
         and {}. Check it against a source you trust: from now on a node reporting another is \
         refused.",
        hex::encode(reported),
        where_
    );
    Ok(reported)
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
    if padded.chars().any(|c: char| !c.is_ascii_hexdigit()) {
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
    circuit: &str,
    args: &[String],
) -> Result<VerifyProofBundle, String> {
    // leanVM embeds the guest programs: `reprove` only reads the circuit
    // from the executable's file name.
    let executable = format!("{}.executable.json", circuit);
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
        return Err(format!(
            "reprove failed: {}",
            zone::sanitize_process_output(&output.stderr)
        ));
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

    Ok(bundle)
}

// ═══════════════════════════════════════════════════════════════════════
// Proving via HTTP proving-service (upstream patch ②)
// ═══════════════════════════════════════════════════════════════════════
//
// POST the witness to a proving-service endpoint and long-poll until the
// proof bundle is ready. Returns the bundle, as `generate_proof` does when
// spawning `reprove` locally; `ProveConfig::make_proof` verifies either.
//
// API contract (the reprove service in services/tzel):
//   POST {url}/v1/jobs    {"program_hash": "<64-hex>", "arguments": [...]}
//     → 202 {"job_id": "...", "status": "queued", ...}
//   GET  {url}/v1/jobs/{id}?wait=30
//     → 200 {"status": "queued|running|done|failed", "proof_bundle": {...}, ...}
//
// The `program_hash` is the canonical leanVM hash of the circuit, pinned in
// the wallet (`tzel_verifier::leanvm_program_hashes`): the service's own
// program registry is not consulted.
//
// HTTP transport uses `ureq` with explicit per-request timeouts:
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

/// Prove through a remote proving service.
///
/// Trust model: the service receives the whole witness, which is everything
/// about the transaction: the spent notes (values, assets, openings), the
/// nullifier keys of their addresses, the one-time signatures, the
/// recipients and amounts. It therefore learns the transaction completely,
/// and with the nullifier keys it can also recognise later spends of other
/// notes of those addresses: use one only if you accept that loss of
/// privacy towards its operator. It cannot spend: the witness holds no reusable spending key,
/// and every signature in it is bound to this transaction. Nor can it make
/// the wallet publish an invalid or a different transaction: the bundle it
/// returns is checked locally against the pinned program hash, the
/// statement the wallet built, and the proof verifier
/// ([`verify_proof_bundle`]), and refused otherwise. At worst it withholds
/// the proof.
///
/// The service URL must be https or loopback, unless `--insecure-http`.
fn generate_proof_via_service(
    service_url: &str,
    circuit: &str,
    args: &[String],
) -> Result<VerifyProofBundle, String> {
    zone::require_secure_url(
        service_url,
        "--proving-service-url",
        insecure_http_override(),
    )?;
    let kind = circuit_kind(circuit)?;
    let program_hash =
        hex::encode(kind.expected_program_hash(&tzel_verifier::leanvm_program_hashes()));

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
                    "Proof received: {} KB, {} public outputs; verifying it locally",
                    bundle.proof_bytes.len() / 1024,
                    bundle.output_preimage.len()
                );
                return Ok(bundle);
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

/// HTTP JSON POST via `ureq`, with explicit connect + global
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
/// `http_post_json`.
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
    w: &mut WalletFile,
    pc: &ProveConfig,
    circuit: &str,
    args: &[String],
    expected: &ExpectedStatement,
) -> Result<Proof, String> {
    // Persist the reserved keys before the proof (and the signatures in it)
    // leave the wallet, refusing any that another copy of the wallet on this
    // host has used meanwhile.
    save_wallet_checked(path, w, &w.reserved_keys)?;
    w.reserved_keys.clear();
    pc.make_proof(circuit, args, expected)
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
        ots_skip_to: std::collections::HashMap::new(),
        spent_notes: vec![],
        tokens: vec![],
        claim_recipients: vec![],
        unmatched_notes: vec![],
        reserved_keys: vec![],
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

/// Refuse an export destination that is the wallet file or one of its
/// sidecars (lock, LMS floor, yield sentinel, network profile), however it is
/// named (symlinks and `..` resolved; hard links detected on Unix), and any
/// other existing file unless `force`.
fn check_export_destination(wallet_path: &str, out: &str, force: bool) -> Result<(), String> {
    let out_resolved = wallet_sidecar_base(out);
    let wallet_resolved = wallet_sidecar_base(wallet_path);
    let protected = [
        wallet_resolved.clone(),
        wallet_lock_path(wallet_path).to_string_lossy().into_owned(),
        wallet_auth_floor_path(wallet_path)
            .to_string_lossy()
            .into_owned(),
        wallet_sidecar_base(&wallet_yield_path(wallet_path).to_string_lossy()),
        wallet_sidecar_base(&default_network_profile_path(wallet_path).to_string_lossy()),
    ];
    if protected.contains(&out_resolved) {
        return Err(format!(
            "refusing to export to {}: it is the wallet file or one of its sidecars",
            out
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(a), Ok(b)) = (std::fs::metadata(out), std::fs::metadata(&wallet_resolved)) {
            if a.dev() == b.dev() && a.ino() == b.ino() {
                return Err(format!(
                    "refusing to export to {}: it is the wallet file (a hard link)",
                    out
                ));
            }
        }
    }
    if std::fs::symlink_metadata(out).is_ok() && !force {
        return Err(format!(
            "{} already exists; pass --force to overwrite it",
            out
        ));
    }
    Ok(())
}

fn write_json_stdout_or_file<T: Serialize>(
    value: &T,
    wallet_path: &str,
    out: Option<&str>,
    force: bool,
) -> Result<(), String> {
    let data = serde_json::to_string_pretty(value).map_err(|e| format!("serialize json: {}", e))?;
    if let Some(path) = out {
        check_export_destination(wallet_path, path, force)?;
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

fn cmd_export_detect(path: &str, out: Option<&str>, force: bool) -> Result<(), String> {
    let w = load_wallet(path)?;
    // Export detection root only: holder can derive per-address dk_d_j
    // for known address indices, but cannot decrypt memos or spend.
    let exported = WatchKeyMaterial::from_detect_wallet(&w);
    write_json_stdout_or_file(&exported, path, out, force)
}

fn cmd_export_view(path: &str, out: Option<&str>, force: bool) -> Result<(), String> {
    let w = load_wallet(path)?;
    // Export incoming_seed plus public address metadata so delegated viewers
    // can decrypt and validate incoming notes without spend authority.
    let exported = WatchKeyMaterial::from_view_wallet(&w);
    write_json_stdout_or_file(&exported, path, out, force)
}

fn cmd_export_outgoing(path: &str, out: Option<&str>, force: bool) -> Result<(), String> {
    let w = load_wallet(path)?;
    // Export outgoing_seed only: holder can recover sender-encrypted output metadata,
    // but cannot detect incoming notes or spend.
    let exported = WatchKeyMaterial::from_outgoing_wallet(&w);
    write_json_stdout_or_file(&exported, path, out, force)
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
        zone.notes_since(block, cursor, usize::MAX).map(|page| page.feed)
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

/// One whole scan step, as `cmd_sync` runs it over a single batch: recover
/// the feed's notes, then prune spent notes, confirmed pending spends and
/// drained pools.
#[cfg(test)]
fn apply_scan_feed(
    w: &mut WalletFile,
    feed: &NotesFeedResp,
    nullifiers: impl IntoIterator<Item = F>,
    pool_balances: &std::collections::HashMap<(F, F), u64>,
) -> ScanSummary {
    let mut seen_cms = Vec::new();
    let nullifiers: Vec<F> = nullifiers.into_iter().collect();
    let batch = apply_scan_feed_recover_batch(w, feed, &nullifiers, &mut seen_cms);
    let mut summary = apply_scan_feed_finalize(w, &seen_cms, pool_balances);
    summary.found = batch.found;
    summary.spent = batch.spent;
    summary.confirmed_pending = batch.confirmed_pending;
    summary
}

/// What one batch of a sync changed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct BatchSummary {
    found: usize,
    spent: usize,
    confirmed_pending: usize,
    /// Pending spends dropped because another operation spent some of their
    /// notes: they can never apply.
    conflicted_pending: usize,
}

/// Cooperative-yield sync: process the feed for one batch of commits.
/// Pushes any newly-recovered notes into `w.notes`, archives the notes whose
/// nullifier the batch's blocks spent (`nullifiers`, from their receipts),
/// drops the pending spends they confirm, and advances `w.scanned` to
/// `feed.next_cursor`. Spends are applied at every batch, before the
/// checkpoint that moves the cursor past their blocks: a later sync does not
/// read those blocks again. The pending-pool prune is deferred to
/// `apply_scan_feed_finalize` after the loop completes, so it sees the
/// cumulative cm set.
///
/// A recovered note that is in the archive (a `rescan` reading it again) is
/// restored: if it is spent after all, a block the rescan reads later
/// archives it again.
///
/// Extends `seen_cms` with every cm in this batch (including unrecovered
/// ones — see `apply_scan_feed_finalize` for why that defensive cm set
/// matters).
fn apply_scan_feed_recover_batch(
    w: &mut WalletFile,
    feed: &NotesFeedResp,
    nullifiers: &[F],
    seen_cms: &mut Vec<F>,
) -> BatchSummary {
    use rayon::prelude::*;

    // Extend `seen_cms` with every cm in this batch (recoverable or not).
    // The defensive cm set matters for the finalize-pin fix from PR #24's
    // audit — see the cumulative-known-cm rationale in
    // `apply_scan_feed_finalize`.
    seen_cms.extend(feed.notes.iter().map(|nm| nm.cm));

    // FrodoKEM-976 trial-decrypt is ~5-6 ms per attempt × |addresses| per
    // memo. `try_recover_note` only reads `&self` on the wallet; the
    // master_sk and address list don't change inside this call; recovered
    // notes are independent. Hand the per-memo recovery off to rayon's
    // default thread pool here, then merge sequentially below to preserve
    // the deterministic `println!`-then-push order the test suite relies
    // on.
    let scanner = w.note_scanner();
    let recovered: Vec<Option<Recovered>> = feed
        .notes
        .par_iter()
        .map(|nm| scanner.try_recover(nm))
        .collect();

    let mut known_notes: std::collections::HashSet<(usize, F)> =
        w.notes.iter().map(|n| (n.index, n.cm)).collect();
    let mut found = 0usize;
    let mut new_unmatched = 0usize;
    let mut notes = Vec::new();
    for r in recovered.into_iter().flatten() {
        match r {
            Recovered::Note(note) => notes.push(note),
            Recovered::Unmatched(u) => {
                if !w
                    .unmatched_notes
                    .iter()
                    .any(|x| x.index == u.index && x.cm == u.cm)
                {
                    w.unmatched_notes.push(u);
                    new_unmatched += 1;
                }
            }
        }
    }
    if new_unmatched > 0 {
        eprintln!(
            "tzel-wallet: warning — {} note(s) of this wallet carry an asset the wallet does not \
             know (the node's asset list may leave it out); kept as unmatched, and tried again \
             at every sync: track the token with `tzel-wallet token add` to recover them",
            new_unmatched
        );
    }
    for note in notes {
        if known_notes.insert((note.index, note.cm)) {
            let archived = w
                .spent_notes
                .iter()
                .position(|n| n.index == note.index && n.cm == note.cm);
            if let Some(pos) = archived {
                w.spent_notes.remove(pos);
                println!(
                    "  restored: v={} cm={} index={} (archived as spent, read again)",
                    note.v,
                    short(&note.cm),
                    note.index
                );
            } else {
                println!(
                    "  found: v={} cm={} index={}",
                    note.v,
                    short(&note.cm),
                    note.index
                );
            }
            w.notes.push(note);
            found += 1;
        }
    }

    let nf_set: std::collections::HashSet<F> = nullifiers.iter().copied().collect();
    // An unmatched note spent on chain was spent by another copy of the
    // wallet that knew its asset: nothing is left to recover.
    w.unmatched_notes.retain(|u| !nf_set.contains(&u.nullifier));
    let (spent, kept): (Vec<Note>, Vec<Note>) = std::mem::take(&mut w.notes)
        .into_iter()
        .partition(|n| nf_set.contains(&note_nullifier(n)));
    w.notes = kept;
    let spent_count = spent.len();
    for note in spent {
        if !w
            .spent_notes
            .iter()
            .any(|n| n.index == note.index && n.cm == note.cm)
        {
            w.spent_notes.push(note);
        }
    }
    // A pending spend whose nullifiers are all spent was applied (an
    // operation's nullifiers are spent in one block, whose receipts a page
    // reads whole). One with only some spent conflicts with an operation
    // that was applied instead, so it can never apply: it is dropped too,
    // and its other notes are selectable again. Either way every note of
    // it whose nullifier is on chain was archived above.
    let mut confirmed_pending = 0usize;
    let mut conflicted_pending = 0usize;
    w.pending_spends.retain(|pending| {
        let spent = pending
            .nullifiers
            .iter()
            .filter(|nf| nf_set.contains(*nf))
            .count();
        if spent == 0 {
            true
        } else {
            if spent == pending.nullifiers.len() {
                confirmed_pending += 1;
            } else {
                conflicted_pending += 1;
                eprintln!(
                    "tzel-wallet: pending {} ({}) conflicts with an applied operation that \
                     spent {} of its {} notes; it can never apply, and its other notes are \
                     selectable again",
                    pending.description,
                    pending.operation_hash.as_deref().unwrap_or("no hash"),
                    spent,
                    pending.nullifiers.len()
                );
            }
            false
        }
    });

    w.scanned = feed.next_cursor;
    BatchSummary {
        found,
        spent: spent_count,
        confirmed_pending,
        conflicted_pending,
    }
}

/// Drop the pending spends the zone can no longer apply, after a sync that
/// read every block up to `block`; returns the dropped ones.
///
/// The zone writes receipts for applied operations only: one it refused,
/// or one that never reached a block, leaves no trace, and its notes would
/// stay locked. A sequenced operation's proof must be against a root that
/// is the zone's tip, or was within its root-validity window
/// ([`zone::ROOT_WINDOW_BLOCKS`] blocks). So a pending spend is given up
/// once the tree had already grown past its root's size
/// (`root_tree_size`) at block `block - PENDING_SPEND_EXPIRY_BLOCKS`: its
/// root left the tip at least that long ago, past the window and its
/// margin, and no sequencer will include it. `tree_size_at` reads the
/// zone's tree size at a past block; when it fails (a node without that
/// state), nothing is dropped.
///
/// Dropping never re-enables a note whose nullifier is on chain: the sync
/// that ends at `block` has read the receipts of every block up to it, and
/// archived every note they spend; a pending spend applied by then was
/// confirmed and removed, not expired. A spend first seen by this sync
/// without a submission block or root size (written before they were
/// recorded) is stamped with `block` and the tree size at `block`, which
/// can only make its expiry later.
///
/// A forced operation (through the L1 delayed inbox) may use any past
/// root, so the bytes of a given-up spend, which are public, could still be
/// forced in later by anyone. That cannot double-spend: a new spend of the
/// same notes and the old one share nullifiers, and only the first applied
/// counts; the next sync archives the notes either way.
fn expire_pending_spends(
    w: &mut WalletFile,
    block: u64,
    tree_size_now: u64,
    tree_size_at: &mut dyn FnMut(u64) -> Result<u64, String>,
) -> Vec<PendingSpend> {
    for pending in &mut w.pending_spends {
        if pending.submitted_at.is_none() || pending.root_tree_size.is_none() {
            pending.submitted_at.get_or_insert(block);
            pending.root_tree_size.get_or_insert(tree_size_now);
        }
    }
    let Some(check_block) = block.checked_sub(PENDING_SPEND_EXPIRY_BLOCKS) else {
        return Vec::new();
    };
    let due = w.pending_spends.iter().any(|p| {
        p.submitted_at
            .is_some_and(|s| s.saturating_add(PENDING_SPEND_EXPIRY_BLOCKS) <= block)
    });
    if !due {
        return Vec::new();
    }
    let size_then = match tree_size_at(check_block) {
        Ok(size) => size,
        Err(e) => {
            eprintln!(
                "tzel-wallet: cannot read the zone's tree size at block {} ({}); pending spends \
                 older than {} blocks stay pending (`abandon-pending` gives one up by hand)",
                check_block, e, PENDING_SPEND_EXPIRY_BLOCKS
            );
            return Vec::new();
        }
    };
    let (expired, kept): (Vec<PendingSpend>, Vec<PendingSpend>) =
        std::mem::take(&mut w.pending_spends)
            .into_iter()
            .partition(|p| match (p.submitted_at, p.root_tree_size) {
                (Some(s), Some(z)) => {
                    s.saturating_add(PENDING_SPEND_EXPIRY_BLOCKS) <= block && size_then > z
                }
                _ => false,
            });
    w.pending_spends = kept;
    expired
}

/// Final pass after batched scanning: applies the pending-pool prune using
/// the cumulative `seen_cms` accumulated across every batch, plus the
/// wallet's own notes, spent ones included.
///
/// The known-cm set merges two sources:
///   * `w.notes` and `w.spent_notes` — every shield/transfer/unshield output
///     cm the wallet has ever recovered. Cumulative across syncs, which
///     handles "user runs sync twice and only the first contained the cm"
///     and "user multi-stage drains a pool, sync 2 only contains cm2 but
///     cm1 was absorbed in sync 1".
///   * `seen_cms` — defensively covers cms in this run's feed that the
///     wallet didn't recover (e.g., wallet restored without the kem keys
///     for the recipient address).
///
/// Counting the archived notes matters because a shielded cm that has
/// since been spent would otherwise be unknown and leave the
/// `PendingDeposit` pinned forever. A `PendingDeposit` is pruned once its
/// recipient cm is known AND its pool reads zero balance.
fn apply_scan_feed_finalize(
    w: &mut WalletFile,
    seen_cms: &[F],
    pool_balances: &std::collections::HashMap<(F, F), u64>,
) -> ScanSummary {
    let mut known_cms: std::collections::HashSet<F> = w
        .notes
        .iter()
        .chain(w.spent_notes.iter())
        .map(|n| n.cm)
        .collect();
    known_cms.extend(seen_cms.iter().copied());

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
        // The batch counts are tallied by the caller across all batches.
        found: 0,
        spent: 0,
        confirmed_pending: 0,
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
    /// Note `i` lands in block `i + 1`, a batch of one per block (its receipt the member's).
    #[derive(Clone, Default)]
    pub(super) struct MockZone {
        /// Published notes (`cm || enc`) and their commitments.
        pub notes: Vec<Vec<u8>>,
        pub cms: Vec<F>,
        /// Blocks whose receipts cannot be read.
        pub failing_blocks: std::collections::HashSet<u64>,
        /// The nullifiers the operation that appended note `i` spent.
        pub spends: HashMap<usize, Vec<F>>,
        pub pools: HashMap<(F, F), u64>,
        pub assets: Vec<F>,
        pub auth_domain: F,
        /// Any other durable value (asset records, claims), by path.
        pub extra: HashMap<String, Vec<u8>>,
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
                    let spends = self.spends.get(&i).cloned().unwrap_or_default();
                    vec![(block - 1, vec![self.notes[i].clone()], spends)]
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
            for ((asset, pkh), balance) in &self.pools {
                if key == zone::path::pool(asset, pkh) {
                    return Ok(Some(u128::from(*balance).to_le_bytes().to_vec()));
                }
            }
            Ok(self.extra.get(key).cloned())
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
            max_fee_mutez: zone::DEFAULT_MAX_FEE_MUTEZ,
            allow_insecure_http: false,
            dal: None,
            auth_domain: None,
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
            ots_skip_to: std::collections::HashMap::new(),
            spent_notes: vec![],
            tokens: vec![],
            claim_recipients: vec![],
            unmatched_notes: vec![],
            reserved_keys: vec![],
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
            ots_skip_to: std::collections::HashMap::new(),
            spent_notes: vec![],
            tokens: vec![],
            claim_recipients: vec![],
            unmatched_notes: vec![],
            reserved_keys: vec![],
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

    fn bare_note(index: usize, v: u64, asset_id: F) -> Note {
        Note {
            nk_spend: ZERO,
            nk_tag: ZERO,
            auth_root: ZERO,
            d_j: ZERO,
            v,
            rseed: ZERO,
            cm: u64_to_felt(index as u64 + 1),
            index,
            addr_index: 0,
            asset_id,
        }
    }

    /// A token spend draws the token's notes for the amount and tez notes
    /// for the fees (always tez), with the change of each; a tez spend
    /// draws tez for both. Never more than MAX_INPUTS notes.
    #[test]
    fn spends_select_token_notes_for_the_amount_and_tez_for_the_fees() {
        let token_id = token::TokenAsset::parse_ref(
            "ethereum:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48;k=12",
        )
        .unwrap()
        .asset_id();
        let mut w = test_wallet(0);
        w.notes.push(bare_note(0, 700, token_id));
        w.notes.push(bare_note(1, 400, token_id));
        w.notes.push(bare_note(2, 50, ASSET_TEZ));
        w.notes.push(bare_note(3, 30, ASSET_TEZ));

        let sel = w.select_spend(&token_id, 1000, 60).unwrap();
        assert_eq!(sel.selected, vec![0, 1, 2, 3]);
        assert_eq!(sel.change_primary, 100);
        assert_eq!(sel.change_tez, 20);
        // Every selected token note precedes the tez ones.
        assert!(sel.selected[..2]
            .iter()
            .all(|&i| w.notes[i].asset_id == token_id));

        let sel = w.select_spend(&token_id, 300, 40).unwrap();
        assert_eq!(sel.selected, vec![0, 2]);
        assert_eq!((sel.change_primary, sel.change_tez), (400, 10));

        // Tez spends never touch the token's notes.
        let sel = w.select_spend(&ASSET_TEZ, 20, 40).unwrap();
        assert_eq!(sel.selected, vec![2, 3]);
        assert_eq!((sel.change_primary, sel.change_tez), (20, 0));
        assert!(w.select_spend(&ASSET_TEZ, 41, 40).is_err());

        // Not enough of the token, or not enough tez for the fees.
        assert!(w.select_spend(&token_id, 1101, 1).is_err());
        let e = w.select_spend(&token_id, 1, 81).unwrap_err();
        assert!(e.contains("paid in tez"), "{e}");
        // Fees of zero spend no tez.
        let sel = w.select_spend(&token_id, 1, 0).unwrap();
        assert_eq!(sel.selected, vec![0]);

        // Above MAX_INPUTS in all: refused.
        let mut w = test_wallet(0);
        for i in 0..4 {
            w.notes.push(bare_note(i, 10, token_id));
        }
        w.notes.push(bare_note(4, 5, ASSET_TEZ));
        w.notes.push(bare_note(5, 5, ASSET_TEZ));
        assert!(w.select_spend(&token_id, 40, 5).is_ok());
        let e = w.select_spend(&token_id, 40, 10).unwrap_err();
        assert!(e.contains("caps inputs"), "{e}");

        // Notes in a pending spend are not selected.
        let nf = note_nullifier(&w.notes[0]);
        w.register_pending_spend(vec![nf], "t".into(), None, None, None);
        assert!(w.select_spend(&token_id, 40, 5).is_err());
        let sel = w.select_spend(&token_id, 30, 5).unwrap();
        assert!(!sel.selected.contains(&0));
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
        // An FA2 asset as the zone derives it: token_ref and exponent.
        let fa2_asset =
            token::TokenAsset::parse_ref("tezos:KT1Jg4fj5wwnKHuW8aa9uDX6dRYBdjXhm2sJ#0;k=0")
                .unwrap()
                .asset_id();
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
        // An FA2 asset as the zone derives it: token_ref and exponent.
        let fa2_asset =
            token::TokenAsset::parse_ref("tezos:KT1Jg4fj5wwnKHuW8aa9uDX6dRYBdjXhm2sJ#0;k=0")
                .unwrap()
                .asset_id();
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
        cmd_export_view(wallet_path_str, Some(material_path_str), false).expect("export view");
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
        cmd_export_detect(wallet_path_str, Some(material_path_str), false).expect("export detect");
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
        cmd_export_view(wallet_path_str, Some(view_path_str), false).expect("export view");
        cmd_export_detect(wallet_path_str, Some(detect_path_str), false).expect("export detect");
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
        cmd_export_view(wallet_path_str, Some(material_path_str), false).expect("export view");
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
        cmd_export_detect(wallet_path_str, Some(material_path_str), false).expect("export detect");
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
        cmd_export_view(wallet_path_str, Some(material_path_str), false).expect("export view");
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
    fn test_load_wallet_skips_ahead_from_a_stale_backup() {
        TEST_LMS_RESTORE_SKIP.with(|c| c.set(Some(5)));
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
        // Behind its floor: brought up to it, then 5 more keys skipped.
        let mut restored = load_wallet(wallet_path_str).expect("stale restore loads");
        assert_eq!(restored.addresses[0].bds.next_index, 0);
        assert_eq!(restored.ots_skip_to.get(&0), Some(&6));
        assert_eq!(
            restored.wallet_auth_floor().ots_key_indices.get(&0),
            Some(&6)
        );
        let (key_idx, _, _, _) = restored.reserve_next_auth(0).expect("sign after the skip");
        assert_eq!(key_idx, 6);
        assert!(restored.ots_skip_to.is_empty());
        save_wallet(wallet_path_str, &restored).expect("save restored wallet");
        // Saved: up to date with its floor, no further skip.
        let reloaded = load_wallet(wallet_path_str).expect("reload");
        assert_eq!(reloaded.addresses[0].bds.next_index, 7);
        assert!(reloaded.ots_skip_to.is_empty());
        TEST_LMS_RESTORE_SKIP.with(|c| c.set(None));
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
        assert!(
            err.contains("wallet is inconsistent"),
            "unexpected error: {}",
            err
        );

        // Without the floor sidecar, it is refused as a signed wallet with no
        // floor; with the override, the mismatch itself is still refused.
        std::fs::remove_file(wallet_auth_floor_path(wallet_path_str)).unwrap();
        let err = match load_wallet(wallet_path_str) {
            Ok(_) => panic!("inconsistent key index must be rejected"),
            Err(err) => err,
        };
        assert!(
            err.contains(ACCEPT_MISSING_LMS_FLOOR_ENV),
            "unexpected error: {}",
            err
        );
        let mut wallet: WalletFile =
            serde_json::from_str(&std::fs::read_to_string(&wallet_path).unwrap()).unwrap();
        let err = wallet.materialize_addresses().unwrap_err();
        assert!(
            err.contains("wallet is inconsistent"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_load_wallet_refuses_a_signed_wallet_without_its_floor() {
        TEST_LMS_RESTORE_SKIP.with(|c| c.set(Some(3)));
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();

        // A wallet that never signed has nothing to roll back.
        save_wallet(wallet_path_str, &test_wallet(1)).expect("save wallet");
        std::fs::remove_file(wallet_auth_floor_path(wallet_path_str)).unwrap();
        let mut wallet = load_wallet(wallet_path_str).expect("unsigned wallet loads");
        // But it is a copy: it skips ahead before signing.
        assert_eq!(wallet.ots_skip_to.get(&0), Some(&3));

        let (key_idx, _, _, _) = wallet.reserve_next_auth(0).expect("advance auth state");
        assert_eq!(key_idx, 3);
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
        // The override lets it load (as a restored wallet, which skips).
        let loaded: WalletFile =
            serde_json::from_str(&std::fs::read_to_string(&wallet_path).unwrap()).unwrap();
        assert!(
            refuse_signed_wallet_without_floor(wallet_path_str, &loaded, false, false, true)
                .is_ok()
        );
        // A host-wide floor is a floor.
        assert!(
            refuse_signed_wallet_without_floor(wallet_path_str, &loaded, false, true, false)
                .is_ok()
        );
        TEST_LMS_RESTORE_SKIP.with(|c| c.set(None));
    }

    #[test]
    fn test_lms_restore_skip_stays_in_its_bounds() {
        assert_eq!(lms_restore_skip_from(0), LMS_RESTORE_SKIP_MIN);
        assert_eq!(
            lms_restore_skip_from(LMS_RESTORE_SKIP_MAX - LMS_RESTORE_SKIP_MIN),
            LMS_RESTORE_SKIP_MAX
        );
        for r in [1, 1535, 1536, 1537, 77_777, u32::MAX - 1, u32::MAX] {
            let skip = lms_restore_skip_from(r);
            assert!(
                (LMS_RESTORE_SKIP_MIN..=LMS_RESTORE_SKIP_MAX).contains(&skip),
                "{skip}"
            );
        }
        // Real draws, too.
        for _ in 0..32 {
            let skip = lms_restore_skip();
            assert!(
                (LMS_RESTORE_SKIP_MIN..=LMS_RESTORE_SKIP_MAX).contains(&skip),
                "{skip}"
            );
        }
        // At least 16 restores fit in every address's keys.
        assert!(16 * LMS_RESTORE_SKIP_MAX as usize <= AUTH_TREE_SIZE);
    }

    fn floor_of(w: &WalletFile, addr_counter: u32, indices: &[(u32, u32)]) -> WalletAuthFloor {
        WalletAuthFloor {
            wallet_fingerprint: hash(&w.master_sk),
            addr_counter,
            ots_key_indices: indices.iter().copied().collect(),
            host_id: None,
        }
    }

    #[test]
    fn test_lms_floors_take_the_max_and_skip_when_restored() {
        let mut skip = || 10u32;

        // Up to date with both floors: nothing changes.
        let mut w = test_wallet(2);
        let level = floor_of(&w, 2, &[(0, 0), (1, 0)]);
        assert!(!apply_lms_floors(
            &mut w,
            &[&level, &level],
            false,
            &mut skip
        ));
        assert!(w.ots_skip_to.is_empty());

        // Behind the sidecar on address 0 and the host floor on address 1:
        // the max of all three, then the restore skip on every address.
        let sidecar = floor_of(&w, 2, &[(0, 4), (1, 1)]);
        let host = floor_of(&w, 2, &[(0, 2), (1, 7)]);
        assert!(apply_lms_floors(
            &mut w,
            &[&sidecar, &host],
            false,
            &mut skip
        ));
        assert_eq!(w.ots_skip_to.get(&0), Some(&14));
        assert_eq!(w.ots_skip_to.get(&1), Some(&17));
        assert_eq!(w.wallet_auth_floor().ots_key_indices.get(&1), Some(&17));
        // The BDS state itself only moves when the address signs.
        assert_eq!(w.addresses[0].bds.next_index, 0);

        // A restore the caller knows of (copy without sidecar, seed-only
        // recovery, override) skips even with no floor behind.
        let mut w = test_wallet(2);
        assert!(apply_lms_floors(&mut w, &[], true, &mut skip));
        assert_eq!(w.ots_skip_to.get(&0), Some(&10));
        assert_eq!(w.ots_skip_to.get(&1), Some(&10));

        // A floor with more addresses: the count follows, and an address not
        // derived yet will be derived at its skipped index.
        let mut w = test_wallet(1);
        let more = floor_of(&w, 3, &[(0, 0), (2, 5)]);
        assert!(apply_lms_floors(&mut w, &[&more], false, &mut skip));
        assert_eq!(w.addr_counter, 3);
        assert_eq!(w.ots_skip_to.get(&0), Some(&10));
        assert_eq!(w.ots_key_indices.get(&1), Some(&10));
        assert_eq!(w.ots_key_indices.get(&2), Some(&15));

        // Never past the last key.
        let mut w = test_wallet(1);
        let mut huge = || u32::MAX;
        assert!(apply_lms_floors(&mut w, &[], true, &mut huge));
        assert_eq!(w.ots_skip_to.get(&0), Some(&(AUTH_TREE_SIZE as u32)));
        assert!(w.reserve_next_auth(0).unwrap_err().contains("exhausted"));
    }

    #[test]
    fn test_reserve_next_auth_advances_to_a_pending_skip() {
        let mut w = test_wallet(1);
        let ask_j = derive_ask(&w.account().ask_base, 0);
        let pub_seed = w.addresses[0].auth_pub_seed;
        // A small tree, so that the expected path is cheap to rebuild.
        let (small, root) = AuthBdsState::new_with_params(&ask_j, &pub_seed, 4, 2).unwrap();
        w.addresses[0].bds = small;
        w.addresses[0].auth_root = root;
        w.ots_key_indices.insert(0, 0);
        w.ots_skip_to.insert(0, 5);
        let (key_idx, auth_root, _, path) = w.reserve_next_auth(0).expect("reserve");
        assert_eq!(key_idx, 5);
        assert_eq!(auth_root, root);
        let (expected, _) =
            AuthBdsState::from_index_with_params(&ask_j, &pub_seed, 5, 4, 2).unwrap();
        assert_eq!(path, expected.current_path());
        assert!(w.ots_skip_to.is_empty());
        assert_eq!(w.ots_key_indices.get(&0), Some(&6));
    }

    #[test]
    fn test_host_wide_floor_catches_a_restored_wallet_directory() {
        TEST_LMS_RESTORE_SKIP.with(|c| c.set(Some(4)));
        let state = tempfile::tempdir().unwrap();
        TEST_HOST_FLOOR_DIR.with(|d| *d.borrow_mut() = Some(state.path().join("tzel")));
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();
        let floor_path = wallet_auth_floor_path(wallet_path_str);

        let original = test_wallet(1);
        save_wallet(wallet_path_str, &original).expect("save");
        let backup_wallet = std::fs::read(&wallet_path).unwrap();
        let backup_floor = std::fs::read(&floor_path).unwrap();
        let host_path = host_floor_path(&hash(&original.master_sk)).expect("host floor path");
        assert!(host_path.exists());

        let mut advanced = load_wallet(wallet_path_str).expect("load");
        let _ = advanced.reserve_next_auth(0).expect("sign");
        let _ = advanced.reserve_next_auth(0).expect("sign");
        save_wallet(wallet_path_str, &advanced).expect("save advanced");
        let host: WalletAuthFloor =
            serde_json::from_str(&std::fs::read_to_string(&host_path).unwrap()).unwrap();
        assert_eq!(host.ots_key_indices.get(&0), Some(&2));

        // The wallet's directory, sidecar included, restored from a backup:
        // only the host-wide floor remembers the two keys.
        std::fs::write(&wallet_path, &backup_wallet).unwrap();
        std::fs::write(&floor_path, &backup_floor).unwrap();
        let restored = load_wallet(wallet_path_str).expect("restored wallet loads");
        assert_eq!(restored.ots_skip_to.get(&0), Some(&6));

        // The host-wide floor never goes down, whichever copy saves.
        save_host_auth_floor(&floor_of(&original, 1, &[(0, 1)])).unwrap();
        let host: WalletAuthFloor =
            serde_json::from_str(&std::fs::read_to_string(&host_path).unwrap()).unwrap();
        assert_eq!(host.ots_key_indices.get(&0), Some(&2));

        // Another wallet's floor under this wallet's name is refused.
        let mut other = floor_of(&original, 1, &[(0, 0)]);
        other.wallet_fingerprint = [0x77; 32];
        std::fs::write(&host_path, serde_json::to_string(&other).unwrap()).unwrap();
        match load_wallet(wallet_path_str) {
            Ok(_) => panic!("another wallet's host-wide floor must be refused"),
            Err(err) => assert!(err.contains("another wallet"), "{err}"),
        }

        TEST_HOST_FLOOR_DIR.with(|d| *d.borrow_mut() = None);
        TEST_LMS_RESTORE_SKIP.with(|c| c.set(None));
    }

    /// A host for the install-ID tests: its own host-wide floor directory.
    fn use_host(state: &std::path::Path) {
        TEST_HOST_FLOOR_DIR.with(|d| *d.borrow_mut() = Some(state.to_path_buf()));
    }

    #[test]
    fn test_sidecar_names_this_hosts_install_id() {
        let state = tempfile::tempdir().unwrap();
        use_host(state.path());
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();
        save_wallet(wallet_path_str, &test_wallet(1)).expect("save");
        let id = read_host_install_id()
            .unwrap()
            .expect("an install ID was made");
        assert_eq!(id.len(), 64);
        assert_eq!(host_install_id().unwrap().as_deref(), Some(id.as_str()));
        let sidecar: WalletAuthFloor = serde_json::from_str(
            &std::fs::read_to_string(wallet_auth_floor_path(wallet_path_str)).unwrap(),
        )
        .unwrap();
        assert_eq!(sidecar.host_id.as_deref(), Some(id.as_str()));
        // The host-wide floor carries no install ID.
        let host = read_host_auth_floor(&sidecar.wallet_fingerprint)
            .unwrap()
            .unwrap();
        assert_eq!(host.host_id, None);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(host_install_id_path().unwrap())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        TEST_HOST_FLOOR_DIR.with(|d| *d.borrow_mut() = None);
    }

    #[test]
    fn test_reopen_on_the_same_host_does_not_skip() {
        let state = tempfile::tempdir().unwrap();
        use_host(state.path());
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();
        let mut w = test_wallet(1);
        let _ = w.reserve_next_auth(0).expect("sign");
        save_wallet(wallet_path_str, &w).expect("save");
        for _ in 0..3 {
            let mut w = load_wallet(wallet_path_str).expect("reopen");
            assert!(w.ots_skip_to.is_empty(), "a reopen must not skip");
            save_wallet(wallet_path_str, &w).expect("save");
            let (key_idx, _, _, _) = w.reserve_next_auth(0).expect("sign");
            save_wallet(wallet_path_str, &w).expect("save");
            assert!(key_idx >= 1);
        }
        let w = load_wallet(wallet_path_str).expect("reopen");
        assert!(w.ots_skip_to.is_empty());
        assert_eq!(w.addresses[0].bds.next_index, 4);
        TEST_HOST_FLOOR_DIR.with(|d| *d.borrow_mut() = None);
    }

    #[test]
    fn test_whole_directory_restored_on_a_new_host_skips() {
        TEST_LMS_RESTORE_SKIP.with(|c| c.set(Some(7)));
        let host_a = tempfile::tempdir().unwrap();
        let host_b = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();
        let floor_path = wallet_auth_floor_path(wallet_path_str);

        // Host A signs once, then the directory is backed up.
        use_host(host_a.path());
        let mut w = test_wallet(1);
        let _ = w.reserve_next_auth(0).expect("sign");
        save_wallet(wallet_path_str, &w).expect("save");
        let backup_wallet = std::fs::read(&wallet_path).unwrap();
        let backup_floor = std::fs::read(&floor_path).unwrap();
        // Host A keeps signing after the backup.
        let mut w = load_wallet(wallet_path_str).expect("load");
        let _ = w.reserve_next_auth(0).expect("sign");
        let _ = w.reserve_next_auth(0).expect("sign");
        save_wallet(wallet_path_str, &w).expect("save");

        // The backup, wallet and sidecar alike, restored on a fresh host B:
        // nothing there remembers keys 1 and 2, so the wallet must skip.
        use_host(host_b.path());
        std::fs::write(&wallet_path, &backup_wallet).unwrap();
        std::fs::write(&floor_path, &backup_floor).unwrap();
        let mut restored = load_wallet(wallet_path_str).expect("restored wallet loads");
        assert_eq!(restored.ots_skip_to.get(&0), Some(&8));
        let (key_idx, _, _, _) = restored.reserve_next_auth(0).expect("sign");
        assert_eq!(key_idx, 8);
        save_wallet(wallet_path_str, &restored).expect("save on host B");
        // Saved on B: B's ID adopted, so B's next reopen does not skip again.
        let reopened = load_wallet(wallet_path_str).expect("reopen on B");
        assert!(reopened.ots_skip_to.is_empty());
        assert_eq!(reopened.addresses[0].bds.next_index, 9);

        TEST_HOST_FLOOR_DIR.with(|d| *d.borrow_mut() = None);
        TEST_LMS_RESTORE_SKIP.with(|c| c.set(None));
    }

    #[test]
    fn test_wallet_alternating_between_two_hosts_skips_each_time() {
        TEST_LMS_RESTORE_SKIP.with(|c| c.set(Some(3)));
        let host_a = tempfile::tempdir().unwrap();
        let host_b = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();

        use_host(host_a.path());
        let mut w = test_wallet(1);
        let _ = w.reserve_next_auth(0).expect("sign");
        save_wallet(wallet_path_str, &w).expect("save on A");
        let mut expected_next = 1u32;
        for round in 0..4 {
            // A directory synced between two hosts: each switch is a restore.
            let host = if round % 2 == 0 { &host_b } else { &host_a };
            use_host(host.path());
            let mut w = load_wallet(wallet_path_str).expect("load on the other host");
            assert_eq!(
                w.ots_skip_to.get(&0),
                Some(&(expected_next + 3)),
                "round {round}: a switch of host must skip"
            );
            let (key_idx, _, _, _) = w.reserve_next_auth(0).expect("sign");
            assert_eq!(key_idx, expected_next + 3);
            save_wallet(wallet_path_str, &w).expect("save");
            expected_next = key_idx + 1;
        }

        TEST_HOST_FLOOR_DIR.with(|d| *d.borrow_mut() = None);
        TEST_LMS_RESTORE_SKIP.with(|c| c.set(None));
    }

    #[test]
    fn test_sidecar_written_elsewhere_rules() {
        let signed = WalletAuthFloor {
            wallet_fingerprint: [1; 32],
            addr_counter: 1,
            ots_key_indices: [(0, 3)].into_iter().collect(),
            host_id: Some("a".repeat(64)),
        };
        let unsigned = WalletAuthFloor {
            ots_key_indices: [(0, 0)].into_iter().collect(),
            ..signed.clone()
        };
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        // Same host, its floor present: a plain reopen.
        assert!(!sidecar_written_elsewhere(&signed, true, Some(&a)));
        // Another host's ID, or an ID while this host has none.
        assert!(sidecar_written_elsewhere(&signed, true, Some(&b)));
        assert!(sidecar_written_elsewhere(&unsigned, false, Some(&b)));
        assert!(sidecar_written_elsewhere(&signed, false, None));
        // Signed, and no host floor here, whatever the ID says.
        assert!(sidecar_written_elsewhere(&signed, false, Some(&a)));
        // A sidecar from before install IDs: only the missing host floor tells.
        let legacy = WalletAuthFloor {
            host_id: None,
            ..signed.clone()
        };
        assert!(!sidecar_written_elsewhere(&legacy, true, Some(&a)));
        assert!(sidecar_written_elsewhere(&legacy, false, Some(&a)));
        assert!(sidecar_written_elsewhere(&legacy, false, None));
        let legacy_unsigned = WalletAuthFloor {
            host_id: None,
            ..unsigned
        };
        assert!(!sidecar_written_elsewhere(&legacy_unsigned, false, None));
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
            ots_skip_to: std::collections::HashMap::new(),
            spent_notes: vec![],
            tokens: vec![],
            claim_recipients: vec![],
            unmatched_notes: vec![],
            reserved_keys: vec![],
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
            ots_skip_to: std::collections::HashMap::new(),
            spent_notes: vec![],
            tokens: vec![],
            claim_recipients: vec![],
            unmatched_notes: vec![],
            reserved_keys: vec![],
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
            for (node_idx, pair) in nodes.as_chunks::<2>().0.iter().enumerate() {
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
            Some(10),
            Some(2),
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
        w.register_pending_spend(
            vec![spent_nf],
            "transfer 40".into(),
            Some("opHash".into()),
            Some(10),
            Some(6),
        );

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

    /// A wallet with two notes (40 and 25) both locked by one pending spend
    /// submitted at block 100 against a tree of 7 notes.
    fn wallet_with_a_pending_spend() -> (WalletFile, F, F) {
        let mut w = test_wallet(1);
        let note_0 = wallet_note_for_address(&w, 0, 40, felt_tag(b"expiry-note-0"), 0);
        let note_1 = wallet_note_for_address(&w, 0, 25, felt_tag(b"expiry-note-1"), 1);
        let (nf_0, nf_1) = (note_nullifier(&note_0), note_nullifier(&note_1));
        w.notes = vec![note_0, note_1];
        w.register_pending_spend(
            vec![nf_0, nf_1],
            "transfer 60".into(),
            Some("0xop".into()),
            Some(100),
            Some(7),
        );
        assert_eq!(w.available_balance(), 0);
        (w, nf_0, nf_1)
    }

    #[test]
    fn test_scan_drops_a_pending_spend_another_operation_conflicts_with() {
        let (mut w, nf_0, _) = wallet_with_a_pending_spend();
        let feed = NotesFeedResp {
            notes: vec![],
            next_cursor: 8,
        };
        // Another operation spent note 0 only: the pending spend can never
        // apply, so note 1 is selectable again and note 0 archived.
        let summary = apply_scan_feed(&mut w, &feed, vec![nf_0], &Default::default());
        assert_eq!(summary.spent, 1);
        assert_eq!(summary.confirmed_pending, 0);
        assert!(w.pending_spends.is_empty());
        assert_eq!(w.notes.len(), 1);
        assert_eq!(w.notes[0].v, 25);
        assert_eq!(w.available_balance(), 25);
        assert_eq!(w.spent_notes.len(), 1);
    }

    #[test]
    fn test_pending_spend_expires_only_past_the_root_window() {
        let expiry = PENDING_SPEND_EXPIRY_BLOCKS;
        assert!(expiry > zone::ROOT_WINDOW_BLOCKS);
        // Not yet due: nothing is read, nothing dropped.
        let (mut w, _, _) = wallet_with_a_pending_spend();
        let mut reads = Vec::new();
        let expired = expire_pending_spends(&mut w, 100 + expiry - 1, 50, &mut |b| {
            reads.push(b);
            Ok(50)
        });
        assert!(expired.is_empty());
        assert!(reads.is_empty());
        assert_eq!(w.pending_spends.len(), 1);

        // Due, but the tree had not grown past the root's 7 notes at the
        // check block: the root may still be the tip, or left it too
        // recently, so a sequencer could still include the operation.
        let (mut w, _, _) = wallet_with_a_pending_spend();
        let block = 100 + expiry + 5_000;
        let expired = expire_pending_spends(&mut w, block, 50, &mut |b| {
            assert_eq!(b, block - expiry);
            Ok(7)
        });
        assert!(expired.is_empty());
        assert_eq!(w.pending_spends.len(), 1);

        // Due, and the root was superseded by the check block: given up,
        // both notes selectable again.
        let (mut w, _, _) = wallet_with_a_pending_spend();
        let expired = expire_pending_spends(&mut w, 100 + expiry, 50, &mut |b| {
            assert_eq!(b, 100);
            Ok(8)
        });
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].operation_hash.as_deref(), Some("0xop"));
        assert!(w.pending_spends.is_empty());
        assert_eq!(w.available_balance(), 65);

        // A node that cannot read the past block: nothing is dropped.
        let (mut w, _, _) = wallet_with_a_pending_spend();
        let expired =
            expire_pending_spends(&mut w, 100 + expiry, 50, &mut |_| Err("pruned".into()));
        assert!(expired.is_empty());
        assert_eq!(w.pending_spends.len(), 1);
    }

    #[test]
    fn test_pending_spend_from_before_expiry_is_stamped_conservatively() {
        let (mut w, _, _) = wallet_with_a_pending_spend();
        w.pending_spends[0].submitted_at = None;
        w.pending_spends[0].root_tree_size = None;
        let expiry = PENDING_SPEND_EXPIRY_BLOCKS;
        // First sync after the upgrade, at block 500 with 30 notes.
        let expired = expire_pending_spends(&mut w, 500, 30, &mut |_| Ok(1_000));
        assert!(expired.is_empty());
        assert_eq!(w.pending_spends[0].submitted_at, Some(500));
        assert_eq!(w.pending_spends[0].root_tree_size, Some(30));
        // It counts from there, and needs the tree past 30 notes.
        assert!(expire_pending_spends(&mut w, 500 + expiry - 1, 40, &mut |_| Ok(1_000)).is_empty());
        assert!(expire_pending_spends(&mut w, 500 + expiry, 40, &mut |_| Ok(30)).is_empty());
        assert_eq!(
            expire_pending_spends(&mut w, 500 + expiry, 40, &mut |_| Ok(31)).len(),
            1
        );
    }

    #[test]
    fn test_expiry_never_reenables_a_note_spent_on_chain() {
        // The operation was applied after all, in a block the sync read:
        // the scan confirms the pending spend and archives both notes, so
        // the expiry that follows has nothing to give up and no note
        // comes back.
        let (mut w, nf_0, nf_1) = wallet_with_a_pending_spend();
        let feed = NotesFeedResp {
            notes: vec![],
            next_cursor: 9,
        };
        let summary = apply_scan_feed(&mut w, &feed, vec![nf_0, nf_1], &Default::default());
        assert_eq!(summary.confirmed_pending, 1);
        let expiry = PENDING_SPEND_EXPIRY_BLOCKS;
        let expired = expire_pending_spends(&mut w, 100 + expiry * 2, 9, &mut |_| Ok(9));
        assert!(expired.is_empty());
        assert!(w.notes.is_empty());
        assert_eq!(w.available_balance(), 0);
        assert_eq!(w.spent_notes.len(), 2);
    }

    #[test]
    fn test_abandon_pending_needs_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.json");
        let path = wallet_path.to_str().unwrap();
        let (mut w, _, _) = wallet_with_a_pending_spend();
        w.register_pending_spend(vec![[9; 32]], "unshield 5".into(), None, None, None);
        save_wallet(path, &w).unwrap();

        // Listing changes nothing.
        cmd_abandon_pending(path, None, false, false).expect("list");
        assert_eq!(load_wallet(path).unwrap().pending_spends.len(), 2);
        // Without --yes: refused, nothing changes.
        let err = cmd_abandon_pending(path, Some(0), false, false).unwrap_err();
        assert!(err.contains("--yes"), "{err}");
        assert!(err.contains("transfer 60"), "{err}");
        assert_eq!(load_wallet(path).unwrap().pending_spends.len(), 2);
        assert!(cmd_abandon_pending(path, Some(5), false, true).is_err());
        // Confirmed: only the one named goes.
        cmd_abandon_pending(path, Some(0), false, true).expect("abandon");
        let w = load_wallet(path).unwrap();
        assert_eq!(w.pending_spends.len(), 1);
        assert_eq!(w.pending_spends[0].description, "unshield 5");
        assert_eq!(w.available_balance(), 65);
        cmd_abandon_pending(path, None, true, true).expect("abandon all");
        assert!(load_wallet(path).unwrap().pending_spends.is_empty());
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
        let mut deposits = [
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
            reprove_bin: "/definitely/missing/reprove".into(),
            proving_service_url: None,
        };
        let err = persist_wallet_and_make_proof(
            wallet_path_str,
            &mut loaded,
            &pc,
            "run_transfer",
            &args,
            &ExpectedStatement {
                circuit: CircuitKind::Transfer,
                n_inputs: 1,
                sighash: ZERO,
            },
        )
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
            reprove_bin: "/definitely/missing/reprove".into(),
            proving_service_url: None,
        };
        let err = persist_wallet_and_make_proof(
            wallet_path_str,
            &mut loaded,
            &pc,
            "run_unshield",
            &args,
            &ExpectedStatement {
                circuit: CircuitKind::Unshield,
                n_inputs: 1,
                sighash: ZERO,
            },
        )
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
                        "label": asset_label(&w, asset),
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
                println!(
                    "  {}: {} (available: {})",
                    asset_label(&w, asset),
                    describe_units(&w, asset, *total),
                    avail
                );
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
        profile.validate()?;
        profile.check_transport(insecure_http_override())?;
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
                "Deposit pools ({}): {}",
                asset_label(w, &asset),
                describe_units(w, &asset, u128::from(total))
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
type SyncCheckpointHook = Box<dyn Fn(&str, usize) + Send + 'static>;
#[cfg(test)]
static SYNC_CHECKPOINT_HOOK: std::sync::OnceLock<std::sync::Mutex<Option<SyncCheckpointHook>>> =
    std::sync::OnceLock::new();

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
    // race the cursor past the tree size we're scanning to. The spends come
    // from the receipts of the blocks read up to it, and pool-balance reads
    // use it too, so the finalize prune sees a consistent view.
    let block = zone.head().map_err(diagnose)?;
    // Notes do not name their asset: the scan tries every registered one,
    // and every one the wallet itself knows of (its tokens and pools), in
    // case the node leaves one out. Notes no asset matched before are tried
    // again.
    set_known_assets(&zone.assets(block).map_err(diagnose)?);
    set_known_assets(&w.own_assets());
    let rematched = w.retry_unmatched_notes();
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
    let mut totals = BatchSummary::default();
    let mut seen_cms: Vec<F> = Vec::new();
    let mut yielded = false;

    while w.scanned < tree_size {
        // At most `checkpoint_every` notes per batch, then a checkpoint.
        let page = zone
            .notes_since(block, w.scanned, checkpoint_every)
            .map_err(diagnose)?;
        if page.feed.next_cursor <= w.scanned {
            return Err(diagnose(format!(
                "the zone returned no note at index {}",
                w.scanned
            )));
        }
        let batch =
            apply_scan_feed_recover_batch(&mut w, &page.feed, &page.nullifiers, &mut seen_cms);
        totals.found += batch.found;
        totals.spent += batch.spent;
        totals.confirmed_pending += batch.confirmed_pending;
        totals.conflicted_pending += batch.conflicted_pending;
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

    // Final flush: even when we yielded, the pool prune is best-effort
    // against whatever we did scan — running it once at the end (rather than
    // every batch) keeps the overhead sub-1% on long initial syncs. If no
    // batches were processed at all because tree_size==w.scanned, this still
    // produces a coherent ScanSummary for the printed banner. Spends were
    // applied batch by batch, from the receipts.
    // Pool balances must read at the SAME pinned block as the note slice
    // and the nullifier set; otherwise an operation that drains a pool
    // between the note scan and the finalize would silently evict a
    // `pending_deposit` whose `shielded_cm` was never observed in this
    // run's `seen_cms`.
    let pool_balances = load_pool_balances(&zone, block, &w.pending_deposits).map_err(diagnose)?;
    let mut summary = apply_scan_feed_finalize(&mut w, &seen_cms, &pool_balances);
    summary.found = totals.found + rematched;
    summary.spent = totals.spent;
    summary.confirmed_pending = totals.confirmed_pending;
    // Only a sync that read every block up to `block` knows which pending
    // spends did not apply by then.
    if !yielded && w.scanned == tree_size {
        let expired =
            expire_pending_spends(&mut w, block, tree_size as u64, &mut |b| zone.tree_size(b));
        for p in &expired {
            eprintln!(
                "tzel-wallet: gave up pending {} ({}), submitted at block {}: not applied by \
                 block {}, and its root left the zone's validity window; its notes are \
                 selectable again",
                p.description,
                p.operation_hash.as_deref().unwrap_or("no hash"),
                p.submitted_at.unwrap_or(0),
                block
            );
        }
        if totals.conflicted_pending > 0 || !expired.is_empty() {
            eprintln!(
                "tzel-wallet: {} pending spend(s) dropped as conflicting, {} given up",
                totals.conflicted_pending,
                expired.len()
            );
        }
    }
    save_wallet(path, &w)?;
    if !w.unmatched_notes.is_empty() {
        eprintln!(
            "tzel-wallet: {} note(s) of this wallet are unmatched: no known asset gives their \
             commitment. Track their token (`tzel-wallet token add`) and sync again.",
            w.unmatched_notes.len()
        );
    }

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
        "Synced: {} new notes, {} spent archived, {} pending confirmed, {} drained-pool entries pruned, private_available={}, pool_funded_total={}, pools_awaiting_credit={}, pools_drained_pending_scan={}{}",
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

/// `rescan`: sync again from note 0, which rebuilds the note set from the
/// zone (see `apply_scan_feed_recover_batch`: archived notes read again are
/// restored, and archived again only if a receipt spends them).
fn cmd_rescan(path: &str, profile: &ZoneProfile, checkpoint_every: usize) -> Result<(), String> {
    if checkpoint_every == 0 {
        return Err(
            "--checkpoint-every must be > 0 (0 would loop forever without progress)".to_string(),
        );
    }
    let mut w = load_wallet(path)?;
    eprintln!(
        "Rescanning from note 0 (was at {}; {} notes active, {} archived as spent)",
        w.scanned,
        w.notes.len(),
        w.spent_notes.len()
    );
    w.scanned = 0;
    save_wallet(path, &w)?;
    cmd_sync(path, profile, checkpoint_every)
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
    let auth_domain = checked_auth_domain(path, profile, &zone, block)?;

    let mut wallet = load_wallet(path)?;
    let (pubkey_hash, blind, address_index) = new_deposit_pool(path, &mut wallet, &auth_domain)?;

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

/// A fresh deposit pool: a new address, so each deposit has its own
/// pubkey_hash and pools don't aggregate by accident, and a deterministic
/// blind from the address index and the wallet's running deposit nonce
/// (stored locally so pubkey_hash can be re-derived on demand). The caller
/// records the pool in `pending_deposits` and saves the wallet.
fn new_deposit_pool(
    path: &str,
    wallet: &mut WalletFile,
    auth_domain: &F,
) -> Result<(F, F, u32), String> {
    let master_sk = wallet.master_sk;
    let (address_state, recipient_address) = wallet.next_address()?;
    let address_index = address_state.index;
    save_wallet(path, wallet)?;
    let deposit_nonce = wallet.deposit_nonce;
    wallet.deposit_nonce = deposit_nonce
        .checked_add(1)
        .ok_or_else(|| "deposit nonce overflow".to_string())?;
    let blind = derive_deposit_blind(&master_sk, address_index, deposit_nonce);
    let pubkey_hash = deposit_pubkey_hash(
        auth_domain,
        &recipient_address.auth_root,
        &recipient_address.auth_pub_seed,
        &blind,
    );
    Ok((pubkey_hash, blind, address_index))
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
    let auth_domain = checked_auth_domain(path, profile, &zone, block)?;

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
    // Recovering deposits means a newer copy of this wallet was lost: it may
    // have signed with keys this one has not recorded. Skip ahead on every
    // address, before the missing ones are derived (at their skipped index).
    apply_lms_floors(&mut wallet, &[], true, &mut lms_restore_skip);
    eprintln!(
        "Skipping {} to {} one-time keys on every address: a lost copy of this wallet may have \
         used some",
        LMS_RESTORE_SKIP_MIN, LMS_RESTORE_SKIP_MAX
    );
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

/// Drain a deposit pool into a freshly-minted shielded note owned by the
/// pool's auth tree. The shield circuit verifies an in-circuit LM-OTS
/// signature under that same auth tree, binding the request payload (v,
/// fee, producer_fee, output commitments) so a delegated prover holding
/// the witness still cannot redirect funds. Each shield consumes one
/// LM-OTS key from the pool-owning address's auth tree (mirroring transfer
/// / unshield).
/// Publish an operation's payload on the DAL and submit the operation to
/// the sequencer.
/// `abandon-pending`: list the pending spends, or drop the one numbered
/// `index` (or `all` of them) when `yes` confirms it.
fn cmd_abandon_pending(
    path: &str,
    index: Option<usize>,
    all: bool,
    yes: bool,
) -> Result<(), String> {
    let mut w = load_wallet(path)?;
    let describe = |i: usize, p: &PendingSpend| {
        format!(
            "  [{}] {} ({} notes, operation {}, submitted at block {})",
            i,
            p.description,
            p.nullifiers.len(),
            p.operation_hash.as_deref().unwrap_or("unknown"),
            p.submitted_at
                .map(|b| b.to_string())
                .unwrap_or_else(|| "unknown".into()),
        )
    };
    let chosen: Vec<usize> = match (index, all) {
        (None, false) => {
            let listing: Vec<String> = w
                .pending_spends
                .iter()
                .enumerate()
                .map(|(i, p)| describe(i, p))
                .collect();
            user_out!(
                json: { "pending" => listing.len(), "listing" => &listing },
                human: "{} pending spend(s){}{}",
                listing.len(),
                if listing.is_empty() { "" } else { ":\n" },
                listing.join("\n"),
            );
            return Ok(());
        }
        (Some(i), _) => {
            if i >= w.pending_spends.len() {
                return Err(format!(
                    "no pending spend [{}]: the wallet has {}",
                    i,
                    w.pending_spends.len()
                ));
            }
            vec![i]
        }
        (None, true) => (0..w.pending_spends.len()).collect(),
    };
    if !yes {
        let listing: Vec<String> = chosen
            .iter()
            .map(|&i| describe(i, &w.pending_spends[i]))
            .collect();
        return Err(format!(
            "would give up:\n{}\nIts notes become selectable again. If the operation is \
             applied after all, a new spend of them is refused (or it is, whichever comes \
             second): no funds are lost, but the payment it makes may still happen. Run \
             `sync` first, then rerun with --yes to confirm.",
            listing.join("\n")
        ));
    }
    let dropped = chosen.len();
    let mut i = 0usize;
    w.pending_spends.retain(|_| {
        let keep = !chosen.contains(&i);
        i += 1;
        keep
    });
    save_wallet(path, &w)?;
    user_out!(
        json: { "abandoned" => dropped, "pending" => w.pending_spends.len() },
        human: "Gave up {} pending spend(s); {} left",
        dropped,
        w.pending_spends.len(),
    );
    Ok(())
}

/// The zone's block number right after a submission was admitted, for
/// its pending spend; the block the proof's snapshot was read at if the
/// head cannot be read (the operation is already submitted: its pending
/// spend must be recorded whatever happens). Either is safe: expiry turns on
/// the root's tree size, not on this block.
fn submission_block(zone: &impl zone::ZoneState, snapshot_block: u64) -> u64 {
    zone.head()
        .map(|head| head.max(snapshot_block))
        .unwrap_or(snapshot_block)
}

/// Aggregate the wallet's own operation, proved, into a batch of one: its
/// root made here with `tzel-aggregator` (the zone verifies roots only).
fn aggregate_alone(member: zone::Member) -> Result<zone::Batch, String> {
    let kind = member.op.kind();
    phase_event!("aggregating", { "kind": kind, "members": 1u64 });
    eprintln!(
        "Aggregating the {} into a batch of one (about 9 s and 0.9 GB on a desktop CPU)...",
        kind
    );
    let started = std::time::Instant::now();
    let batch = zone::aggregate_batch(vec![member])?;
    phase_event!("aggregated", {
        "kind": kind,
        "root_bytes": batch.payload.root.len() as u64,
        "elapsed_ms": started.elapsed().as_millis() as u64,
    });
    Ok(batch)
}

fn submit_to_zone(
    profile: &ZoneProfile,
    batch: &zone::Batch,
    route: &Route,
) -> Result<ZoneSubmission, zone::SubmitError> {
    let publisher = dal_publisher(profile).map_err(zone::SubmitError::definite)?;
    let payload_bytes = batch.payload.encode().len() as u64;
    if let Route::Forced { bridge, rollup } = route {
        phase_event!("forcing", {
            "kind": batch.kind(),
            "payload_bytes": payload_bytes,
        });
        let (submission, call) = zone::prepare_forced(batch, &publisher, bridge, rollup)?;
        print_forced_call(profile, &submission, &call);
        return Ok(submission);
    }
    let node = zone::EvmNode::new(profile);
    phase_event!("submitting", {
        "rpc_url": &profile.rpc_url,
        "kind": batch.kind(),
        "payload_bytes": payload_bytes,
    });
    let submission =
        zone::submit_operation(batch, &publisher, &node, &zone::RetryPolicy::default())?;
    phase_event!("submitted", {
        "tx_hash": &submission.tx_hash,
        "payload_hash": &submission.payload_hash,
        "segments": serde_json::to_value(&submission.segments).unwrap_or(serde_json::Value::Null),
    });
    Ok(submission)
}

/// The `octez-client` options of the profile's L1 key and node, for a
/// printed command.
fn octez_client_args(profile: &ZoneProfile) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(dal) = &profile.dal {
        if let Some(dir) = &dal.octez_client_dir {
            args.extend(["-d".to_string(), dir.clone()]);
        }
        args.extend(["-E".to_string(), dal.octez_node_endpoint.clone()]);
    }
    args
}

/// Tell the user how to send a forced batch: the L1 call, when, and what it
/// is named.
fn print_forced_call(profile: &ZoneProfile, submission: &ZoneSubmission, call: &zone::ForcedCall) {
    let source = profile.dal.as_ref().map(|d| d.source_alias.as_str());
    let command = call.command(&octez_client_args(profile), source);
    let first_level = submission
        .segments
        .iter()
        .map(|s| s.published_level)
        .min()
        .unwrap_or_default();
    let deadline = first_level.saturating_add(zone::MAX_FORCED_DAL_AGE_LEVELS);
    let when = format!(
        "Send it once the payload's DAL slots (published at L1 level {}) are attested, and before \
         L1 level {}: the zone refuses a forced batch whose slots are not attested or older than \
         {} levels. The bridge burns {} tez and passes the operation on in {} chunk(s); the \
         sequencer must include it, or the kernel does after the delayed inbox's timeout.",
        first_level,
        deadline,
        zone::MAX_FORCED_DAL_AGE_LEVELS,
        call.amount_tez,
        call.chunks,
    );
    if json_mode() {
        let mut v = serde_json::to_value(call).unwrap_or(serde_json::Value::Null);
        if let Some(map) = v.as_object_mut() {
            map.insert("command".into(), serde_json::Value::String(command.clone()));
            map.insert("dal_published_level".into(), first_level.into());
            map.insert("send_before_level".into(), deadline.into());
        }
        user_json_put("forced_call", v);
        eprintln!("Forced {} (not sent): {}", submission.kind, command);
        eprintln!("{}", when);
    } else {
        println!(
            "The {} is ready to force through the L1 delayed bridge (not sent). Send this call:",
            submission.kind
        );
        println!("  {}", command);
        println!("{}", when);
    }
}

/// Submit an operation that spends notes, with its pending spend (and, for
/// a token unshield, the claim's recipient) registered and saved first: a
/// crash or a lost answer after the operation left cannot leave its notes
/// selectable again. Once admitted, the spend gets the operation's hash.
/// When the operation surely was not admitted (never sent, or refused) the
/// pending spend is dropped again; when the answer was lost it is kept, as
/// the sequencer may have admitted it: a sync confirms it, or expires it
/// once its root is out of the zone's window.
fn submit_with_pending_spend(
    path: &str,
    w: &mut WalletFile,
    zone: &impl zone::ZoneState,
    snapshot_block: u64,
    pending: PendingSpend,
    claim: Option<ClaimRecipient>,
    submit: impl FnOnce() -> Result<ZoneSubmission, zone::SubmitError>,
) -> Result<ZoneSubmission, String> {
    let added_claim = match claim {
        Some(c) if !w.claim_recipients.contains(&c) => {
            w.claim_recipients.push(c.clone());
            Some(c)
        }
        _ => None,
    };
    let nullifiers = pending.nullifiers.clone();
    w.pending_spends.push(pending);
    save_wallet(path, w)?;
    let ours = |p: &PendingSpend| p.nullifiers == nullifiers && p.operation_hash.is_none();
    match submit() {
        Ok(submission) => {
            let block = submission_block(zone, snapshot_block);
            if let Some(p) = w.pending_spends.iter_mut().rev().find(|p| ours(p)) {
                p.operation_hash = Some(submission.tx_hash.clone());
                p.submitted_at = Some(p.submitted_at.unwrap_or(block).max(block));
            }
            save_wallet(path, w)?;
            Ok(submission)
        }
        Err(e) if e.definite => {
            if let Some(i) = w.pending_spends.iter().rposition(&ours) {
                w.pending_spends.remove(i);
            }
            if let Some(c) = added_claim {
                w.claim_recipients.retain(|x| *x != c);
            }
            save_wallet(path, w)?;
            Err(format!(
                "{} (not admitted: its notes are selectable again)",
                e.message
            ))
        }
        Err(e) => Err(format!(
            "{}. The operation may have reached the sequencer: its notes stay pending until a \
             sync sees it applied, or it expires (`tzel-wallet abandon-pending` gives it up by \
             hand)",
            e.message
        )),
    }
}

/// How the user lets a command choose its burned fee.
#[derive(Clone, Copy, Debug, Default)]
struct FeeChoice {
    /// `--fee`: an explicit burned fee instead of the profile's quote.
    requested: Option<u64>,
    /// `--allow-fee-above-max`: pay a burned fee above the profile's
    /// `max_fee_mutez`.
    allow_above_max: bool,
    /// `shield --allow-high-fee-share`: shield even when the fees take more
    /// than [`MAX_SHIELD_FEE_SHARE_PERCENT`] of what the shield draws.
    allow_high_share: bool,
}

/// The burned fee of an operation, and what it was computed from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FeeQuote {
    fee: u64,
    /// The node's current base fee, in wei per gas.
    base_fee_per_gas: u128,
    /// The fee the worst-case operation needs at that base fee.
    worst_required: u64,
    /// The profile's margin, when the fee is the quote and not `--fee`.
    margin_percent: Option<u32>,
    max_fee: u64,
}

/// The burned fee of a new operation, sent as a batch of one. The fee is a
/// public output of the proof, fixed before the operation is aggregated
/// (and before a spend's inputs are picked), so it covers a member of the
/// most notes and inputs and the largest root the zone takes, which a batch
/// of one pays in full: by default the current required fee for those, with
/// the profile's margin. A requested fee must at least cover that worst
/// case at the current base fee.
///
/// The base fee comes from the configured node, so the fee is capped by the
/// profile's `max_fee_mutez`: above it the wallet refuses unless the user
/// passes `--allow-fee-above-max`.
fn zone_tx_fee(
    zone: &impl zone::ZoneState,
    profile: &ZoneProfile,
    choice: FeeChoice,
) -> Result<FeeQuote, String> {
    quote_tx_fee(zone.base_fee_per_gas()?, profile, choice)
}

fn quote_tx_fee(
    base_fee_per_gas: u128,
    profile: &ZoneProfile,
    choice: FeeChoice,
) -> Result<FeeQuote, String> {
    let worst_required = zone::worst_required_fee(base_fee_per_gas);
    let (fee, margin_percent) = match choice.requested {
        Some(fee) => {
            ensure_required_tx_fee(fee, worst_required)?;
            (fee, None)
        }
        None => (
            zone::offered_fee(base_fee_per_gas, profile.fee_margin_percent),
            Some(profile.fee_margin_percent),
        ),
    };
    if fee > profile.max_fee_mutez && !choice.allow_above_max {
        return Err(format!(
            "burned fee {} mutez ({} tez) is above this profile's max_fee_mutez {} mutez ({} tez): \
             the node reports a base fee of {} wei/gas, so the worst-case operation needs {} mutez. \
             If that is expected, rerun with --allow-fee-above-max (or raise max_fee_mutez with \
             `tzel-wallet profile init --max-fee-mutez ...`)",
            fee,
            mutez_to_tez_string(fee),
            profile.max_fee_mutez,
            mutez_to_tez_string(profile.max_fee_mutez),
            base_fee_per_gas,
            worst_required,
        ));
    }
    Ok(FeeQuote {
        fee,
        base_fee_per_gas,
        worst_required,
        margin_percent,
        max_fee: profile.max_fee_mutez,
    })
}

/// Tell the user what the operation will cost, before the (slow) proof is
/// made: on stderr, so `--json` output stays one document.
fn announce_fee(kind: &str, quote: &FeeQuote, producer_fee: u64) {
    let basis = match quote.margin_percent {
        Some(m) => format!(
            "{}% of the worst-case required fee {} mutez",
            m, quote.worst_required
        ),
        None => format!(
            "--fee (worst-case required fee {} mutez)",
            quote.worst_required
        ),
    };
    eprintln!(
        "Fee for this {}: {} mutez burned ({} tez) + {} mutez producer fee; burned fee = {} at \
         a base fee of {} wei/gas (cap {} mutez)",
        kind,
        quote.fee,
        mutez_to_tez_string(quote.fee),
        producer_fee,
        basis,
        quote.base_fee_per_gas,
        quote.max_fee,
    );
    user_json_put(
        "fee_quote",
        serde_json::json!({
            "fee": quote.fee,
            "producer_fee": producer_fee,
            "base_fee_per_gas": quote.base_fee_per_gas.to_string(),
            "worst_required_fee": quote.worst_required,
            "margin_percent": quote.margin_percent,
            "max_fee": quote.max_fee,
        }),
    );
}

/// Largest share, in percent, the fees (burned + producer) may take of what
/// a tez shield draws from its pool without `--allow-high-fee-share`. A
/// shield without `--amount` drains the whole pool, so a small deposit at a
/// high base fee would otherwise silently turn mostly into fees.
const MAX_SHIELD_FEE_SHARE_PERCENT: u64 = 10;

/// Refuse a tez shield whose fees exceed [`MAX_SHIELD_FEE_SHARE_PERCENT`] of
/// its total draw (`amount + fees`) unless the user allowed it.
fn check_shield_fee_share(amount: u64, fees: u64, allow_high_share: bool) -> Result<(), String> {
    let draw = u128::from(amount) + u128::from(fees);
    if allow_high_share || u128::from(fees) * 100 <= draw * u128::from(MAX_SHIELD_FEE_SHARE_PERCENT)
    {
        return Ok(());
    }
    Err(format!(
        "the fees ({} mutez) are more than {}% of what this shield draws ({} mutez: {} to the \
         note + fees); rerun with --allow-high-fee-share to shield anyway",
        fees, MAX_SHIELD_FEE_SHARE_PERCENT, draw, amount
    ))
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
    // The operation is a batch of one: its member's receipt is named from
    // the batch's hash.
    let receipt = submission.member_hash(0);
    if json_mode() {
        user_json_put(
            "operation_hash",
            serde_json::Value::String(submission.tx_hash.clone()),
        );
        if let Some(r) = &receipt {
            user_json_put("receipt_hash", serde_json::Value::String(r.clone()));
        }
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
        if let Some(r) = &receipt {
            println!("Receipt hash (its member): {}", r);
        }
        println!("{}", hint);
    }
}

fn cmd_shield(
    path: &str,
    profile: &ZoneProfile,
    pubkey_hash_arg: &str,
    amount_arg: Option<u64>,
    asset_id: F,
    fee_choice: FeeChoice,
    ctx: &OpContext,
) -> Result<(), String> {
    let (pc, route) = (ctx.prove, &ctx.route);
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
    let auth_domain = checked_auth_domain(path, profile, &zone, block)?;
    let quote = zone_tx_fee(&zone, profile, fee_choice)?;
    let fee = quote.fee;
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
                hex::encode(asset_id),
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
    if amount_arg.is_none() {
        if is_tez_shield {
            eprintln!(
                "No --amount: shielding the whole pool, {} mutez minus fees = {} mutez",
                pool_balance, amount
            );
        } else {
            eprintln!(
                "No --amount: shielding the whole pool, {} units (fees from the tez pool)",
                amount
            );
        }
    }
    // An FA2 shield pays its fees from the tez pool, which holds nothing
    // else: the share check is for tez shields, whose fees come out of the
    // deposit itself.
    if is_tez_shield {
        check_shield_fee_share(amount, tez_fees, fee_choice.allow_high_share)?;
    }
    announce_fee("shield", &quote, producer_fee);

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
        let expected = ExpectedStatement {
            circuit: CircuitKind::Shield,
            n_inputs: 0,
            sighash,
        };
        persist_wallet_and_make_proof(path, &mut w, pc, "run_shield", &args, &expected)?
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
    let batch = aggregate_alone(zone::shield_operation(&req)?)?;
    let submission = submit_to_zone(profile, &batch, route)?;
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
        "{} shield of {} from pool {} (fee {} + producer_fee {})",
        route.done(),
        amount,
        pubkey_hash_hex(&pubkey_hash),
        fee,
        producer_fee
    );
    print_zone_submission(&submission);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_send(
    path: &str,
    profile: &ZoneProfile,
    to_path: &str,
    amount: u64,
    fee: FeeChoice,
    memo: Option<String>,
    recipient_asset_id: F,
    ctx: &OpContext,
) -> Result<(), String> {
    let (pc, route) = (ctx.prove, &ctx.route);
    // Upstream patch ④: phase event — entered the transfer path.
    phase_event!("op_started", {
        "kind": "transfer",
        "amount": amount,
        "deposit_id": serde_json::Value::Null,
        "recipient": to_path,
    });
    let zone = zone::zone_state(profile);
    let snapshot_block = zone.head()?;
    let snapshot = zone.snapshot(snapshot_block)?;
    let quote = zone_tx_fee(&zone, profile, fee)?;
    let fee = quote.fee;
    announce_fee("transfer", &quote, profile.producer_fee);
    let root = snapshot.current_root();

    let mut w = load_wallet(path)?;
    let outgoing_seed = w.account().outgoing_seed;
    let recipient = load_address(to_path)?;
    let producer_address = &profile.producer_address;

    // Multi-asset note selection.
    //   - When sending tez, we pick tez notes covering amount + fee
    //     + producer_fee (single asset class). change_1 takes the
    //     leftover tez, change_2 is a zero-value tez placeholder.
    //   - When sending a token, we pick notes of the token covering the
    //     recipient amount AND tez notes covering fee + producer_fee.
    //     change_1 carries the token refund, change_2 carries the tez
    //     refund (producer-fee tez stays pinned via the circuit).
    //     The combined input count must still be <= MAX_INPUTS (5).
    let tez_fees = fee
        .checked_add(profile.producer_fee)
        .ok_or_else(|| "transfer total spend overflow".to_string())?;
    let SpendSelection {
        selected,
        change_primary,
        change_tez,
    } = w.select_spend(&recipient_asset_id, amount, tez_fees)?;

    let nullifiers: Vec<F> = selected
        .iter()
        .map(|&i| note_nullifier(&w.notes[i]))
        .collect();
    // Before any one-time key is reserved: every input must be in the tree
    // the proof is made against, at its index.
    for &i in &selected {
        ensure_note_in_tree(&snapshot, &w.notes[i])?;
    }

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
        let expected = ExpectedStatement {
            circuit: CircuitKind::Transfer,
            n_inputs: n,
            sighash,
        };
        persist_wallet_and_make_proof(path, &mut w, pc, "run_transfer", &args, &expected)?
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
    let batch = aggregate_alone(zone::transfer_operation(&req)?)?;
    let nullifiers_hex: Vec<String> = nullifiers.iter().map(hex::encode).collect();
    let pending = PendingSpend {
        nullifiers,
        description: format!("transfer {}", amount),
        operation_hash: None,
        submitted_at: Some(submission_block(&zone, snapshot_block)),
        root_tree_size: Some(snapshot.tree.leaves.len() as u64),
        exit: None,
    };
    let submission =
        submit_with_pending_spend(path, &mut w, &zone, snapshot_block, pending, None, || {
            submit_to_zone(profile, &batch, route)
        })?;

    // Upstream patch ①.
    let cm_1_hex = hex::encode(note_1.cm);
    let cm_2_hex = hex::encode(note_2.cm);
    // producer_cm reports note_4 (the producer-fee note), not note_3
    // (the change_2 tez-refund note).
    let cm_4_hex = hex::encode(note_4.cm);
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
        human: "{} transfer of {} with fee {} + dal fee {} and change {}",
        route.done(), amount, fee, profile.producer_fee, change_primary
    );
    print_zone_submission(&submission);
    Ok(())
}

fn cmd_unshield_zone(
    path: &str,
    profile: &ZoneProfile,
    amount: u64,
    fee: FeeChoice,
    recipient: &str,
    exit_asset_id: F,
    ctx: &OpContext,
) -> Result<(), String> {
    let (pc, route) = (ctx.prove, &ctx.route);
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
    let recipient = zone::zone_recipient(recipient)?;
    let zone = zone::zone_state(profile);
    let snapshot_block = zone.head()?;
    let mut w = load_wallet(path)?;
    // A token exit leaves a claim: check what the zone would refuse before
    // a one-time key is spent on the proof, counting the claims this
    // wallet's unshields still in flight will add.
    let in_flight = w.pending_exit_units(&exit_asset_id, &recipient);
    let exit_token = token_unshield_precheck(
        &zone,
        snapshot_block,
        &exit_asset_id,
        &recipient,
        amount,
        in_flight,
    )?;
    let snapshot = zone.snapshot(snapshot_block)?;
    let quote = zone_tx_fee(&zone, profile, fee)?;
    let fee = quote.fee;
    announce_fee("unshield", &quote, profile.producer_fee);
    let root = snapshot.current_root();

    let outgoing_seed = w.account().outgoing_seed;
    let producer_address = &profile.producer_address;
    let tez_fees = fee
        .checked_add(profile.producer_fee)
        .ok_or_else(|| "unshield total spend overflow".to_string())?;
    // A token exit draws the token's notes for the amount and tez notes for
    // the fees (the producer fee stays tez).
    let SpendSelection {
        selected,
        change_primary,
        change_tez,
    } = w.select_spend(&exit_asset_id, amount, tez_fees)?;

    let nullifiers: Vec<F> = selected
        .iter()
        .map(|&i| note_nullifier(&w.notes[i]))
        .collect();
    // Before any one-time key is reserved: every input must be in the tree
    // the proof is made against, at its index.
    for &i in &selected {
        ensure_note_in_tree(&snapshot, &w.notes[i])?;
    }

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
        let expected = ExpectedStatement {
            circuit: CircuitKind::Unshield,
            n_inputs: n,
            sighash,
        };
        persist_wallet_and_make_proof(path, &mut w, pc, "run_unshield", &args, &expected)?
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
    let batch = aggregate_alone(zone::unshield_operation(&req, exit_asset_id)?)?;
    let nullifiers_hex: Vec<String> = nullifiers.iter().map(hex::encode).collect();
    let exit = exit_token.as_ref().map(|_| PendingExit {
        asset_id: exit_asset_id,
        recipient: recipient.clone(),
        amount,
    });
    let claim = exit_token.as_ref().map(|_| ClaimRecipient {
        asset_id: exit_asset_id,
        recipient: recipient.clone(),
    });
    let pending = PendingSpend {
        nullifiers,
        description: format!("unshield {}", amount),
        operation_hash: None,
        submitted_at: Some(submission_block(&zone, snapshot_block)),
        root_tree_size: Some(snapshot.tree.leaves.len() as u64),
        exit,
    };
    let submission =
        submit_with_pending_spend(path, &mut w, &zone, snapshot_block, pending, claim, || {
            submit_to_zone(profile, &batch, route)
        })?;

    // Upstream patch ①: emit a structured envelope.
    let change_cm_hex = if change_primary > 0 {
        Some(hex::encode(cm_change))
    } else {
        None
    };
    let change_2_cm_hex = if change_tez > 0 {
        Some(hex::encode(cm_change_2))
    } else {
        None
    };
    let outbox_note = match &exit_token {
        None => "The zone pays the recipient, in its runtime, when it applies this unshield."
            .to_string(),
        Some(asset) => format!(
            "The zone leaves the recipient a claim of {} units of {} when it applies this \
             unshield; `tzel-wallet claims` lists it and `tzel-wallet claim` builds the vault call \
             that pays it.",
            amount,
            asset.asset_ref()
        ),
    };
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
            "producer_cm" => hex::encode(producer_note.cm),
            "asset_id" => hex::encode(exit_asset_id),
            "outbox_note" => &outbox_note,
        },
        human: "{} unshield of {} to {} with fee {} + producer fee {}",
        route.done(), amount, recipient, fee, profile.producer_fee
    );
    print_zone_submission(&submission);
    if json_mode() {
        eprintln!("{}", outbox_note);
    } else {
        println!("{}", outbox_note);
    }
    Ok(())
}

/// For an unshield of a token: the zone's record of the asset, once checked
/// that the zone would accept the unshield (§7.4): the asset is registered,
/// the recipient is of its home runtime, and the recipient's claim stays
/// within `2^64 - 1` units, counting `in_flight` units this wallet's
/// pending unshields will add to it. `None` for tez.
fn token_unshield_precheck(
    zone: &impl zone::ZoneState,
    block: u64,
    asset_id: &F,
    recipient: &str,
    amount: u64,
    in_flight: u128,
) -> Result<Option<token::TokenAsset>, String> {
    if *asset_id == ASSET_TEZ {
        return Ok(None);
    }
    let asset = zone.asset(block, asset_id)?.ok_or_else(|| {
        format!(
            "asset {} is not registered in the zone, which refuses to unshield it",
            hex::encode(asset_id)
        )
    })?;
    token::check_home_runtime(&asset, recipient)?;
    let existing = zone.claim(block, asset_id, recipient)?;
    token::check_claim_cap(existing.saturating_add(in_flight), amount).map_err(|e| {
        if in_flight > 0 {
            format!(
                "{} (counting {} units of this wallet's unshields to the recipient still in \
                 flight; a sync drops those once applied)",
                e, in_flight
            )
        } else {
            e
        }
    })?;
    Ok(Some(asset))
}

struct ChangeData {
    d_j: F,
    rseed: F,
    auth_root: F,
    auth_pub_seed: F,
    nk_tag: F,
    mh: F,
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

    /// `--force-l1` takes the delayed bridge and the rollup, checked before
    /// anything is proved; without it the operation goes to the sequencer.
    #[test]
    fn forced_operations_name_the_bridge_and_the_rollup() {
        use clap::Parser;
        const BRIDGE: &str = "KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi";
        const ROLLUP: &str = "sr1Ghq66tYK9y3r8CC1Tf8i8m5nxh8nTvZEf";
        let parse = |extra: &[&str]| {
            let mut args = vec![
                "tzel-wallet",
                "unshield",
                "--amount",
                "5",
                "--recipient",
                "x",
            ];
            args.extend_from_slice(extra);
            match UserCli::try_parse_from(args).expect("parses").cmd {
                UserCmd::Unshield { forced, .. } => forced,
                _ => panic!("an unshield"),
            }
        };
        assert_eq!(parse(&[]).route().unwrap(), Route::Sequencer);
        let forced = parse(&[
            "--force-l1",
            "--delayed-bridge",
            BRIDGE,
            "--rollup-address",
            ROLLUP,
        ]);
        assert_eq!(
            forced.route().unwrap(),
            Route::Forced {
                bridge: BRIDGE.into(),
                rollup: ROLLUP.into()
            }
        );
        let missing = ForcedArgs {
            force_l1: true,
            delayed_bridge: Some(BRIDGE.into()),
            rollup_address: None,
        };
        assert!(missing.route().unwrap_err().contains("--rollup-address"));
        let bad = ForcedArgs {
            rollup_address: Some("sr1; echo".into()),
            ..missing
        };
        assert!(bad.route().is_err());
        // The bridge and rollup alone do not force anything.
        let unused = ForcedArgs {
            force_l1: false,
            delayed_bridge: Some(BRIDGE.into()),
            rollup_address: Some(ROLLUP.into()),
        };
        assert_eq!(unused.route().unwrap(), Route::Sequencer);
    }

    #[test]
    fn the_fee_is_capped_by_the_profile_unless_overridden() {
        let mut profile = sample_profile();
        profile.max_fee_mutez = 40_000;
        let one_gwei = 1_000_000_000u128;
        // 32,646 mutez at 1 gwei with the default 150% margin: under the cap.
        let quote = quote_tx_fee(one_gwei, &profile, FeeChoice::default()).unwrap();
        assert_eq!(quote.fee, 32_646);
        assert_eq!(quote.worst_required, 21_764);
        assert_eq!(quote.margin_percent, Some(150));
        // A node reporting 100 gwei pushes it over: refused...
        let err = quote_tx_fee(100 * one_gwei, &profile, FeeChoice::default()).unwrap_err();
        assert!(
            err.contains("max_fee_mutez") && err.contains("--allow-fee-above-max"),
            "{err}"
        );
        // ...unless the user allows it.
        let allow = FeeChoice {
            allow_above_max: true,
            ..FeeChoice::default()
        };
        assert_eq!(
            quote_tx_fee(100 * one_gwei, &profile, allow).unwrap().fee,
            3_264_528
        );
        // An explicit --fee is capped too, and must still cover the worst case.
        let requested = |fee| FeeChoice {
            requested: Some(fee),
            ..FeeChoice::default()
        };
        assert!(quote_tx_fee(one_gwei, &profile, requested(40_001)).is_err());
        assert_eq!(
            quote_tx_fee(one_gwei, &profile, requested(40_000)).unwrap(),
            FeeQuote {
                fee: 40_000,
                base_fee_per_gas: one_gwei,
                worst_required: 21_764,
                margin_percent: None,
                max_fee: 40_000,
            }
        );
        assert!(quote_tx_fee(one_gwei, &profile, requested(21_763))
            .unwrap_err()
            .contains("below minimum"));
    }

    #[test]
    fn the_fee_margin_and_the_cap_are_validated() {
        let mut profile = sample_profile();
        profile.fee_margin_percent = zone::MAX_FEE_MARGIN_PERCENT;
        assert!(profile.validate().is_ok());
        profile.fee_margin_percent = zone::MAX_FEE_MARGIN_PERCENT + 1;
        assert!(profile.validate().unwrap_err().contains("at most"));
        profile.fee_margin_percent = 99;
        assert!(profile.validate().is_err());
        let mut profile = sample_profile();
        profile.max_fee_mutez = 0;
        assert!(profile.validate().is_err());

        // A profile saved before the cap existed gets the default one.
        let mut old = serde_json::to_value(sample_profile()).unwrap();
        old.as_object_mut().unwrap().remove("max_fee_mutez");
        let parsed: ZoneProfile = serde_json::from_value(old).unwrap();
        assert_eq!(parsed.max_fee_mutez, zone::DEFAULT_MAX_FEE_MUTEZ);
        assert!(!parsed.allow_insecure_http);
    }

    #[test]
    fn a_shield_refuses_fees_that_eat_the_deposit() {
        // 10% of the draw is the limit.
        assert!(check_shield_fee_share(90, 10, false).is_ok());
        let err = check_shield_fee_share(89, 11, false).unwrap_err();
        assert!(err.contains("--allow-high-fee-share"), "{err}");
        assert!(check_shield_fee_share(89, 11, true).is_ok());
        assert!(check_shield_fee_share(0, 1, false).is_err());
        assert!(check_shield_fee_share(u64::MAX, u64::MAX, false).is_err());
    }

    #[test]
    fn profile_urls_must_be_https_or_loopback() {
        let mut profile = sample_profile();
        assert!(profile.check_transport(false).is_ok());
        profile.state_rpc_url = Some("http://state.example.com".into());
        assert!(profile.check_transport(false).is_err());
        assert!(profile.check_transport(true).is_ok());
        profile.state_rpc_url = Some("https://state.example.com".into());
        profile.dal = Some(zone::DalPublisherProfile {
            dal_node_url: "https://dal.example.com".into(),
            slots: vec![4],
            source_alias: "publisher".into(),
            octez_client_bin: "octez-client".into(),
            octez_client_dir: None,
            octez_node_endpoint: "http://l1.example.com".into(),
            octez_protocol: None,
        });
        let err = profile.check_transport(false).unwrap_err();
        assert!(err.contains("octez_node_endpoint"), "{err}");
        profile.allow_insecure_http = true;
        assert!(profile.check_transport(false).is_ok());
    }

    /// Sync with a zone where the wallet's note was spent and its deposit
    /// pool drained: the spend is read from the receipts and the note
    /// archived; the finalize step asks the zone about the wallet's pools
    /// and prunes the drained one.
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

        // Second sync: an operation (appending note 3) spends note 0.
        let spent = synced
            .notes
            .iter()
            .find(|n| n.index == 0)
            .map(note_nullifier)
            .expect("note 0");
        spend_in_new_note(&mut zone, vec![spent]);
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
        // Archived, not deleted.
        assert_eq!(synced.spent_notes.len(), 1);
        assert_eq!(synced.spent_notes[0].index, 0);
    }

    /// Append an operation's note (a copy of a note that is not the
    /// wallet's) whose receipt spends `nullifiers`.
    fn spend_in_new_note(zone: &mut super::tests::MockZone, nullifiers: Vec<F>) {
        let i = zone.notes.len();
        zone.notes.push(zone.notes[i - 1].clone());
        zone.cms.push(zone.cms[i - 1]);
        zone.spends.insert(i, nullifiers);
    }

    /// A node that lies about a spend only hides the note until a rescan
    /// against an honest node, which also archives what is really spent.
    #[test]
    #[serial_test::serial(sync_checkpoint_hook)]
    fn a_lying_node_hides_a_note_until_a_rescan() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wallet_path = dir.path().join("wallet.json");
        let wallet_path_str = wallet_path.to_str().unwrap();
        let mut wallet = super::tests::test_wallet(1);
        wallet.scanned = 0;
        let mut recoverable = std::collections::HashMap::new();
        recoverable.insert(0u64, (40u64, felt_tag(b"rescan-note-0")));
        recoverable.insert(1u64, (60u64, felt_tag(b"rescan-note-1")));
        let zone = sync_zone_for_window(&wallet, 3, &recoverable);
        save_wallet(wallet_path_str, &wallet).expect("save wallet");
        let url = super::tests::spawn_mock_zone(zone.clone());
        cmd_sync(
            wallet_path_str,
            &super::tests::zone_profile_for_url(&url),
            2,
        )
        .expect("sync");
        let synced = load_wallet(wallet_path_str).expect("reload");
        let nf = |index: usize| {
            synced
                .notes
                .iter()
                .find(|n| n.index == index)
                .map(note_nullifier)
                .expect("note")
        };
        let (nf0, nf1) = (nf(0), nf(1));

        // The liar's receipts say note 1 was spent; the honest node's say
        // note 0 was, by the same operation.
        let mut liar = zone.clone();
        spend_in_new_note(&mut liar, vec![nf1]);
        let mut honest = zone;
        spend_in_new_note(&mut honest, vec![nf0]);

        let url = super::tests::spawn_mock_zone(liar);
        cmd_sync(
            wallet_path_str,
            &super::tests::zone_profile_for_url(&url),
            2,
        )
        .expect("sync");
        let lied_to = load_wallet(wallet_path_str).expect("reload");
        assert_eq!(
            lied_to.notes.iter().map(|n| n.index).collect::<Vec<_>>(),
            vec![0]
        );
        assert_eq!(lied_to.spent_notes.len(), 1);
        assert_eq!(lied_to.scanned, 4);

        let url = super::tests::spawn_mock_zone(honest);
        cmd_rescan(
            wallet_path_str,
            &super::tests::zone_profile_for_url(&url),
            2,
        )
        .expect("rescan");
        let rescanned = load_wallet(wallet_path_str).expect("reload");
        assert_eq!(rescanned.scanned, 4);
        assert_eq!(
            rescanned.notes.iter().map(|n| n.index).collect::<Vec<_>>(),
            vec![1]
        );
        assert_eq!(
            rescanned
                .spent_notes
                .iter()
                .map(|n| n.index)
                .collect::<Vec<_>>(),
            vec![0]
        );
        assert!(cmd_rescan(
            wallet_path_str,
            &super::tests::zone_profile_for_url(&url),
            0
        )
        .is_err());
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
            submitted_at: None,
            root_tree_size: None,
            exit: None,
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
            submitted_at: None,
            root_tree_size: None,
            exit: None,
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
            .install(|| {
                apply_scan_feed_recover_batch(&mut wallet_seq, &feed, &[], &mut seen_cms_seq)
            })
            .found;

        // Parallel branch: default global rayon pool.
        let mut seen_cms_par: Vec<F> = Vec::new();
        let found_par =
            apply_scan_feed_recover_batch(&mut wallet_par, &feed, &[], &mut seen_cms_par).found;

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
mod path_tests {
    use super::*;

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

    fn note_at(index: usize, cm: F) -> Note {
        Note {
            nk_spend: ZERO,
            nk_tag: ZERO,
            auth_root: ZERO,
            d_j: ZERO,
            v: 1,
            rseed: ZERO,
            cm,
            index,
            addr_index: 0,
            asset_id: ASSET_TEZ,
        }
    }

    #[test]
    fn a_note_must_be_the_leaf_at_its_index_before_signing() {
        let snapshot = zone::ZoneSnapshot {
            auth_domain: ZERO,
            tree: MerkleTree::from_leaves(vec![[1; 32], [2; 32], [3; 32]]),
        };
        assert!(ensure_note_in_tree(&snapshot, &note_at(1, [2; 32])).is_ok());
        let err = ensure_note_in_tree(&snapshot, &note_at(1, [3; 32])).unwrap_err();
        assert!(err.contains("refusing to sign"), "{err}");
        let err = ensure_note_in_tree(&snapshot, &note_at(3, [3; 32])).unwrap_err();
        assert!(err.contains("outside"), "{err}");
    }

    #[test]
    fn an_export_never_overwrites_the_wallet_or_an_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let wallet = dir.path().join("wallet.json");
        let wallet_str = wallet.to_str().unwrap();
        std::fs::write(&wallet, b"{}").unwrap();
        let other = dir.path().join("other.json");
        let other_str = other.to_str().unwrap();

        // The wallet itself, by any name, and its sidecars: even with --force.
        for out in [
            wallet_str.to_string(),
            format!("{}/./wallet.json", dir.path().display()),
            format!("{}.xmss-floor", wallet_str),
            format!("{}.lock", wallet_str),
            format!("{}.network.json", wallet_str),
        ] {
            let err = check_export_destination(wallet_str, &out, true).unwrap_err();
            assert!(err.contains("sidecars"), "{out}: {err}");
        }
        #[cfg(unix)]
        {
            let link = dir.path().join("link.json");
            std::os::unix::fs::symlink(&wallet, &link).unwrap();
            assert!(check_export_destination(wallet_str, link.to_str().unwrap(), true).is_err());
            let hard = dir.path().join("hard.json");
            std::fs::hard_link(&wallet, &hard).unwrap();
            let err =
                check_export_destination(wallet_str, hard.to_str().unwrap(), true).unwrap_err();
            assert!(err.contains("hard link"), "{err}");
        }

        // A new file is fine; an existing one needs --force.
        assert!(check_export_destination(wallet_str, other_str, false).is_ok());
        std::fs::write(&other, b"x").unwrap();
        let err = check_export_destination(wallet_str, other_str, false).unwrap_err();
        assert!(err.contains("--force"), "{err}");
        assert!(check_export_destination(wallet_str, other_str, true).is_ok());
    }
}

#[cfg(test)]
mod proving_tests {
    use super::*;
    use std::io::{Read, Write};

    /// A shield statement's output preimage and the statement it names.
    fn shield_preimage() -> (Vec<F>, ExpectedStatement) {
        let mut outputs: Vec<F> = (1..=10u8).map(|i| [i; 32]).collect();
        outputs[2] = u64_to_felt(1_000);
        outputs[3] = u64_to_felt(20);
        outputs[4] = u64_to_felt(3);
        let sighash = shield_sighash(
            &outputs[0],
            &outputs[1],
            1_000,
            20,
            3,
            &outputs[5],
            &outputs[6],
            &outputs[7],
            &outputs[8],
            &outputs[9],
        );
        (
            tzel_verifier::output_preimage(statement_hashes::kind::SHIELD, &outputs),
            ExpectedStatement {
                circuit: CircuitKind::Shield,
                n_inputs: 0,
                sighash,
            },
        )
    }

    fn bundle(output_preimage: Vec<F>) -> VerifyProofBundle {
        VerifyProofBundle::from_proof_parts(vec![0x28, 0xb5, 0x2f, 0xfd, 0, 0], output_preimage)
    }

    #[test]
    fn a_proof_of_another_statement_is_refused() {
        let (preimage, expected) = shield_preimage();

        // Another sighash: another transaction.
        let other = ExpectedStatement {
            sighash: [0xaa; 32],
            ..expected
        };
        let err = verify_proof_bundle(&bundle(preimage.clone()), &other).unwrap_err();
        assert!(err.contains("another statement"), "{err}");

        // Another circuit: the program hash does not match the pinned one.
        let transfer = ExpectedStatement {
            circuit: CircuitKind::Transfer,
            n_inputs: 1,
            ..expected
        };
        let err = verify_proof_bundle(&bundle(preimage.clone()), &transfer).unwrap_err();
        assert!(err.contains("not of the transfer program"), "{err}");

        // A program hash other than the pinned one, as a service could claim.
        let mut forged = preimage.clone();
        forged[2] = [0x55; 32];
        let err = verify_proof_bundle(&bundle(forged), &expected).unwrap_err();
        assert!(err.contains("not of the shield program"), "{err}");

        // The right statement, but no valid proof of it.
        let err = verify_proof_bundle(&bundle(preimage), &expected).unwrap_err();
        assert!(err.contains("does not verify"), "{err}");
    }

    /// A proving service that answers one job with `bundle`; the job
    /// request it received.
    fn mock_service(
        bundle: &VerifyProofBundle,
    ) -> (String, std::sync::mpsc::Receiver<serde_json::Value>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let done = serde_json::json!({"status": "done", "proof_bundle": bundle}).to_string();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut data = Vec::new();
                let mut buf = [0u8; 65536];
                let (head, body) = loop {
                    let Ok(n) = stream.read(&mut buf) else { return };
                    if n == 0 {
                        return;
                    }
                    data.extend_from_slice(&buf[..n]);
                    let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let head = String::from_utf8_lossy(&data[..end]).to_string();
                    let len: usize = head
                        .to_ascii_lowercase()
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    if data.len() >= end + 4 + len {
                        break (head, data[end + 4..end + 4 + len].to_vec());
                    }
                };
                let answer = if head.starts_with("POST /v1/jobs") {
                    let _ = tx.send(serde_json::from_slice(&body).unwrap_or_default());
                    r#"{"job_id":"j1","status":"queued"}"#.to_string()
                } else {
                    done.clone()
                };
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        answer.len(),
                        answer
                    )
                    .as_bytes(),
                );
            }
        });
        (format!("http://{}", addr), rx)
    }

    #[test]
    fn a_proving_service_is_given_the_pinned_program_and_its_proof_is_checked() {
        let (preimage, expected) = shield_preimage();
        let (url, jobs) = mock_service(&bundle(preimage));
        let pc = ProveConfig {
            reprove_bin: "/definitely/missing/reprove".into(),
            proving_service_url: Some(url),
        };
        let other = ExpectedStatement {
            sighash: [0xaa; 32],
            ..expected
        };
        let err = pc
            .make_proof("run_shield", &["0x1".to_string()], &other)
            .unwrap_err();
        assert!(err.contains("another statement"), "{err}");
        let job = jobs.recv().expect("the service got a job");
        let pinned = tzel_verifier::leanvm_program_hashes().shield;
        assert_eq!(job["program_hash"], hex::encode(pinned));
        assert_eq!(job["arguments"], serde_json::json!(["0x1"]));
    }

    #[test]
    fn a_remote_proving_service_needs_https() {
        let err =
            generate_proof_via_service("http://prover.example.com", "run_shield", &[]).unwrap_err();
        assert!(err.contains("--insecure-http"), "{err}");
    }
}

#[cfg(test)]
mod detect_service_auth_tests {
    use super::*;
    use std::io::Read as _;

    #[test]
    fn loopback_hosts() {
        for host in [
            "127.0.0.1",
            "127.0.0.1:8789",
            "localhost",
            "LocalHost:1",
            "[::1]",
            "[::1]:8789",
        ] {
            assert!(host_is_loopback(host), "{host}");
        }
        for host in [
            "evil.example",
            "evil.example:8789",
            "127.0.0.1.evil.example",
            "localhost.evil.example:8789",
            "127.0.0.2",
            "0.0.0.0:8789",
            "::1",
            "[::1]x",
            "[::2]:8789",
            "localhost:",
            "localhost:port",
            "localhost:123456",
            "",
        ] {
            assert!(!host_is_loopback(host), "{host}");
        }
    }

    #[test]
    fn loopback_binds() {
        assert!(bind_is_loopback("127.0.0.1:8789"));
        assert!(bind_is_loopback("[::1]:8789"));
        assert!(!bind_is_loopback("0.0.0.0:8789"));
        assert!(!bind_is_loopback("[::]:8789"));
        assert!(!bind_is_loopback("192.0.2.1:8789"));
        assert!(!bind_is_loopback("not an address"));
    }

    #[test]
    fn token_comparison() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
        assert!(constant_time_eq(b"", b""));
    }

    fn auth(loopback_only: bool) -> DetectServiceAuth {
        DetectServiceAuth {
            token: std::sync::Arc::new("t".repeat(64)),
            loopback_only,
        }
    }

    #[test]
    fn refusals() {
        use axum::http::StatusCode;
        let good = format!("Bearer {}", "t".repeat(64));
        let a = auth(true);
        assert_eq!(
            detect_service_refusal(&a, "/v1/status", Some("127.0.0.1:8789"), Some(&good)),
            None
        );
        assert_eq!(
            detect_service_refusal(&a, "/v1/status", Some("127.0.0.1:8789"), None).map(|r| r.0),
            Some(StatusCode::UNAUTHORIZED)
        );
        let wrong = format!("Bearer {}", "u".repeat(64));
        assert_eq!(
            detect_service_refusal(&a, "/v1/sync", Some("localhost"), Some(&wrong)).map(|r| r.0),
            Some(StatusCode::UNAUTHORIZED)
        );
        let bare = "t".repeat(64);
        assert_eq!(
            detect_service_refusal(&a, "/v1/sync", Some("localhost"), Some(&bare)).map(|r| r.0),
            Some(StatusCode::UNAUTHORIZED)
        );
        // A rebinding page: right token or not, a foreign Host is refused.
        assert_eq!(
            detect_service_refusal(&a, "/v1/status", Some("evil.example:8789"), Some(&good))
                .map(|r| r.0),
            Some(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            detect_service_refusal(&a, "/v1/status", None, Some(&good)).map(|r| r.0),
            Some(StatusCode::FORBIDDEN)
        );
        // Health needs no token, but still a loopback Host.
        assert_eq!(
            detect_service_refusal(&a, "/healthz", Some("127.0.0.1"), None),
            None
        );
        assert_eq!(
            detect_service_refusal(&a, "/healthz", Some("evil.example"), None).map(|r| r.0),
            Some(StatusCode::FORBIDDEN)
        );
        // A non-loopback bind takes any Host, never a missing token.
        let open = auth(false);
        assert_eq!(
            detect_service_refusal(&open, "/v1/status", Some("wallet.lan:8789"), Some(&good)),
            None
        );
        assert_eq!(
            detect_service_refusal(&open, "/v1/status", Some("wallet.lan:8789"), None).map(|r| r.0),
            Some(StatusCode::UNAUTHORIZED)
        );
    }

    #[test]
    fn token_file_is_made_once_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let wallet = dir.path().join("watch.json");
        let path = detect_service_token_path(wallet.to_str().unwrap());
        assert!(path.to_str().unwrap().ends_with("watch.json.api-token"));
        let token = load_or_create_detect_service_token(&path).unwrap();
        assert_eq!(token.len(), 64);
        assert_eq!(load_or_create_detect_service_token(&path).unwrap(), token);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let err = load_or_create_detect_service_token(&path).unwrap_err();
            assert!(err.contains("readable by others"), "{err}");
            assert!(!err.contains(&token), "the token must not be printed");
        }
    }

    /// The status line of a raw HTTP/1.1 request to `addr`.
    fn status_of(addr: std::net::SocketAddr, request: &str) -> String {
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = stream.read_to_string(&mut out);
        out.lines().next().unwrap_or_default().to_string()
    }

    #[test]
    fn the_service_checks_host_and_token() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let state = DetectServiceState {
            // No wallet there: an authenticated status request fails in
            // the handler (500), past the authentication.
            wallet: dir.path().join("missing.json").to_str().unwrap().into(),
            sync_lock: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        };
        let app = detect_service_router(state, auth(true));
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let addr = listener.local_addr().unwrap();
        runtime.spawn(async move { axum::serve(listener, app).await });

        let request = |path: &str, host: &str, token: Option<&str>| {
            let auth = token
                .map(|t| format!("Authorization: Bearer {t}\r\n"))
                .unwrap_or_default();
            status_of(
                addr,
                &format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{auth}Connection: close\r\n\r\n"),
            )
        };
        let token = "t".repeat(64);
        let local = format!("127.0.0.1:{}", addr.port());
        assert!(request("/healthz", &local, None).contains(" 200 "));
        assert!(request("/v1/status", &local, None).contains(" 401 "));
        assert!(request("/v1/status", &local, Some("nope")).contains(" 401 "));
        assert!(request("/v1/status", &local, Some(&token)).contains(" 500 "));
        assert!(request("/v1/status", "evil.example", Some(&token)).contains(" 403 "));
        assert!(request("/healthz", "evil.example", None).contains(" 403 "));
        runtime.shutdown_background();
    }
}

#[cfg(test)]
mod audit_fix_tests {
    use super::tests::{
        note_memo_for_wallet_address_with_asset, spawn_mock_zone, test_wallet,
        zone_profile_for_url, MockZone,
    };
    use super::*;

    fn token_asset(r: &str) -> F {
        token::TokenAsset::parse_ref(r).unwrap().asset_id()
    }

    /// A zone whose asset list leaves the note's asset out: the wallet
    /// still finds its note, through the tokens it tracks, or keeps it as
    /// unmatched until it does.
    #[test]
    fn a_node_omitting_an_asset_does_not_lose_the_note() {
        // Assets of this test only: the list of known assets is global.
        let tracked_ref = "ethereum:0x5151515151515151515151515151515151515151;k=0";
        let later_ref = "ethereum:0x5252525252525252525252525252525252525252;k=0";
        let (tracked, later) = (token_asset(tracked_ref), token_asset(later_ref));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.json");
        let path = path.to_str().unwrap();
        let mut w = test_wallet(1);
        w.tokens.push(TrackedToken {
            asset_ref: tracked_ref.into(),
            name: None,
            decimals: None,
        });
        save_wallet(path, &w).unwrap();

        // Neither asset is in the zone's list.
        let mut zone = MockZone::default();
        let nm1 = note_memo_for_wallet_address_with_asset(
            &w,
            0,
            40,
            felt_tag(b"omitted-asset-1"),
            None,
            &tracked,
        );
        let nm2 = note_memo_for_wallet_address_with_asset(
            &w,
            0,
            60,
            felt_tag(b"omitted-asset-2"),
            None,
            &later,
        );
        zone.push_note(&nm1);
        zone.push_note(&nm2);
        let profile = zone_profile_for_url(&spawn_mock_zone(zone));

        cmd_sync(path, &profile, DEFAULT_CHECKPOINT_EVERY).unwrap();
        let w = load_wallet(path).unwrap();
        assert_eq!(w.scanned, 2);
        // The tracked token's note is found though the zone omits it.
        assert_eq!(w.notes.len(), 1);
        assert_eq!((w.notes[0].asset_id, w.notes[0].v), (tracked, 40));
        // The other is kept, not dropped.
        assert_eq!(w.unmatched_notes.len(), 1);
        assert_eq!(
            (w.unmatched_notes[0].index, w.unmatched_notes[0].v),
            (1, 60)
        );

        // Once its token is tracked, the next sync recovers it, without
        // reading the zone's notes again.
        let mut w = w;
        w.tokens.push(TrackedToken {
            asset_ref: later_ref.into(),
            name: None,
            decimals: None,
        });
        save_wallet(path, &w).unwrap();
        cmd_sync(path, &profile, DEFAULT_CHECKPOINT_EVERY).unwrap();
        let w = load_wallet(path).unwrap();
        assert!(w.unmatched_notes.is_empty());
        assert_eq!(w.notes.len(), 2);
        assert_eq!(
            (w.notes[1].asset_id, w.notes[1].v, w.notes[1].index),
            (later, 60, 1)
        );
        // The recovered note spends like any other: its nullifier is the
        // one recorded while it was unmatched.
        let nm3 = note_memo_for_wallet_address_with_asset(
            &w,
            0,
            7,
            felt_tag(b"omitted-asset-3"),
            None,
            &token_asset("ethereum:0x5353535353535353535353535353535353535353;k=0"),
        );
        let mut w = w;
        let feed = NotesFeedResp {
            notes: vec![NoteMemo { index: 2, ..nm3 }],
            next_cursor: 3,
        };
        apply_scan_feed_recover_batch(&mut w, &feed, &[], &mut Vec::new());
        assert_eq!(w.unmatched_notes.len(), 1);
        let nf = w.unmatched_notes[0].nullifier;
        let feed = NotesFeedResp {
            notes: vec![],
            next_cursor: 3,
        };
        apply_scan_feed_recover_batch(&mut w, &feed, &[nf], &mut Vec::new());
        assert!(
            w.unmatched_notes.is_empty(),
            "an unmatched note seen spent is dropped"
        );
    }

    /// The auth_domain is pinned on first use, and a node reporting another
    /// is refused before a pool is made.
    #[test]
    fn a_deposit_is_refused_when_the_node_reports_another_auth_domain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.json");
        let path = path.to_str().unwrap();
        let mut w = test_wallet(3);
        w.addr_counter = 1;
        save_wallet(path, &w).unwrap();
        let domain = felt_tag(b"audit-zone-domain");
        let other = felt_tag(b"audit-other-domain");
        let honest = zone_profile_for_url(&spawn_mock_zone(MockZone {
            auth_domain: domain,
            ..MockZone::default()
        }));
        let lying = zone_profile_for_url(&spawn_mock_zone(MockZone {
            auth_domain: other,
            ..MockZone::default()
        }));
        let profile_path = default_network_profile_path(path);
        save_network_profile(&profile_path, &honest).unwrap();

        // A profile without a pin: the first deposit pins the node's.
        cmd_deposit(path, &honest, 1_000).unwrap();
        assert_eq!(
            load_network_profile(&profile_path).unwrap().auth_domain,
            Some(domain)
        );
        assert_eq!(load_wallet(path).unwrap().pending_deposits.len(), 1);

        // The saved pin holds against another node.
        let e = cmd_deposit(path, &lying, 1_000).unwrap_err();
        assert!(e.contains("pins"), "{e}");
        // So does a pin in the profile given.
        let mut pinned = lying.clone();
        pinned.auth_domain = Some(domain);
        let e = cmd_deposit(path, &pinned, 1_000).unwrap_err();
        assert!(e.contains("pins"), "{e}");
        let e = crate::token_cmds::cmd_deposit_token(
            path,
            &pinned,
            "ethereum:0x5454545454545454545454545454545454545454;k=0",
            crate::token_cmds::TokenAmount::Base("10".into()),
            Some(0),
            None,
        )
        .unwrap_err();
        assert!(e.contains("pins"), "{e}");
        let w = load_wallet(path).unwrap();
        assert_eq!(w.pending_deposits.len(), 1, "no pool made");
        assert_eq!(w.addr_counter, 2, "no address taken");
        assert_eq!(
            parse_auth_domain_hex(&format!("0x{}", hex::encode(domain))).unwrap(),
            domain
        );
        assert!(parse_auth_domain_hex("12").is_err());
    }

    /// Two copies of one wallet at two paths on one host: the second to
    /// persist a reservation of the same one-time key is refused.
    #[test]
    fn a_second_copy_cannot_reuse_a_one_time_key() {
        let state = tempfile::tempdir().unwrap();
        TEST_HOST_FLOOR_DIR.with(|d| *d.borrow_mut() = Some(state.path().to_path_buf()));
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.json");
        let path_b = dir.path().join("b.json");
        let (path_a, path_b) = (path_a.to_str().unwrap(), path_b.to_str().unwrap());
        let w = test_wallet(1);
        save_wallet(path_a, &w).unwrap();
        save_wallet(path_b, &w).unwrap();
        let mut a = load_wallet(path_a).unwrap();
        let mut b = load_wallet(path_b).unwrap();
        let pc = ProveConfig {
            reprove_bin: "/definitely/missing/reprove".into(),
            proving_service_url: None,
        };
        let expected = ExpectedStatement {
            circuit: CircuitKind::Transfer,
            n_inputs: 1,
            sighash: ZERO,
        };
        let args = vec![felt_u64_to_hex(0)];

        let (key_a, ..) = a.reserve_next_auth(0).unwrap();
        let (key_b, ..) = b.reserve_next_auth(0).unwrap();
        assert_eq!(key_a, key_b, "both copies loaded the same state");
        let e =
            persist_wallet_and_make_proof(path_a, &mut a, &pc, "run_transfer", &args, &expected)
                .unwrap_err();
        assert!(e.contains("reprove failed to start"), "{e}");
        let e =
            persist_wallet_and_make_proof(path_b, &mut b, &pc, "run_transfer", &args, &expected)
                .unwrap_err();
        assert!(e.contains("already used by another copy"), "{e}");

        // Reloaded, the second copy signs past the used key.
        let mut b = load_wallet(path_b).unwrap();
        let (key, ..) = b.reserve_next_auth(0).unwrap();
        assert!(key > key_a, "{key} > {key_a}");
        let e =
            persist_wallet_and_make_proof(path_b, &mut b, &pc, "run_transfer", &args, &expected)
                .unwrap_err();
        assert!(e.contains("reprove failed to start"), "{e}");
        TEST_HOST_FLOOR_DIR.with(|d| *d.borrow_mut() = None);
        TEST_LMS_RESTORE_SKIP.with(|c| c.set(None));
    }

    /// The pending spend (and the claim's recipient) is on disk before the
    /// operation is submitted; a definite refusal drops it, a lost answer
    /// keeps it, without a hash.
    #[test]
    fn a_pending_spend_is_registered_before_submitting() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.json");
        let path = path.to_str().unwrap();
        let mut w = test_wallet(1);
        save_wallet(path, &w).unwrap();
        let profile = zone_profile_for_url(&spawn_mock_zone(MockZone::default()));
        let zone = zone::zone_state(&profile);
        let asset = token_asset("ethereum:0x5555555555555555555555555555555555555555;k=0");
        let recipient = "ethereum:0x1111111111111111111111111111111111111111".to_string();
        let pending = |nf: u8| PendingSpend {
            nullifiers: vec![[nf; 32]],
            description: "unshield 5".into(),
            operation_hash: None,
            submitted_at: Some(1),
            root_tree_size: Some(0),
            exit: Some(PendingExit {
                asset_id: asset,
                recipient: recipient.clone(),
                amount: 5,
            }),
        };
        let claim = Some(ClaimRecipient {
            asset_id: asset,
            recipient: recipient.clone(),
        });
        let on_disk_before_submit = || {
            let w = load_wallet(path).unwrap();
            assert_eq!(w.pending_spends.len(), 1);
            assert_eq!(w.pending_spends[0].operation_hash, None);
            assert_eq!(w.claim_recipients.len(), 1);
        };

        let e =
            submit_with_pending_spend(path, &mut w, &zone, 1, pending(1), claim.clone(), || {
                on_disk_before_submit();
                Err(zone::SubmitError::definite(
                    "the sequencer refused the unshield",
                ))
            })
            .unwrap_err();
        assert!(e.contains("not admitted"), "{e}");
        for w in [&w, &load_wallet(path).unwrap()] {
            assert!(w.pending_spends.is_empty());
            assert!(w.claim_recipients.is_empty());
        }

        let e =
            submit_with_pending_spend(path, &mut w, &zone, 1, pending(2), claim.clone(), || {
                on_disk_before_submit();
                Err(zone::SubmitError {
                    message: "no answer from the sequencer".into(),
                    definite: false,
                })
            })
            .unwrap_err();
        assert!(e.contains("may have reached"), "{e}");
        let saved = load_wallet(path).unwrap();
        assert_eq!(saved.pending_spends.len(), 1);
        assert_eq!(saved.pending_spends[0].operation_hash, None);
        assert_eq!(saved.pending_exit_units(&asset, &recipient), 5);
        assert_eq!(saved.claim_recipients.len(), 1);

        let s = submit_with_pending_spend(path, &mut w, &zone, 1, pending(3), claim, || {
            Ok(ZoneSubmission {
                kind: "unshield".into(),
                tx_hash: "0xop".into(),
                payload_len: 0,
                payload_hash: String::new(),
                segments: vec![],
            })
        })
        .unwrap();
        assert_eq!(s.tx_hash, "0xop");
        let saved = load_wallet(path).unwrap();
        assert_eq!(saved.pending_spends.len(), 2);
        assert_eq!(saved.pending_spends[0].operation_hash, None);
        assert_eq!(
            saved.pending_spends[1].operation_hash.as_deref(),
            Some("0xop")
        );
        assert_eq!(saved.pending_exit_units(&asset, &recipient), 10);
        assert_eq!(saved.claim_recipients.len(), 1);

        // A pending spend without a hash expires like any other.
        let mut saved = saved;
        let expired =
            expire_pending_spends(&mut saved, 1 + PENDING_SPEND_EXPIRY_BLOCKS, 5, &mut |_| {
                Ok(1)
            });
        assert_eq!(expired.len(), 2);
    }
}
