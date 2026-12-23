//! The prover's argument files: the felt lists the wallet writes for the prover (`reprove`, apps/prover), one layout
//! per kind (`shield`, `transfer`, `unshield`; the layouts and the `run_*` names date from the Cairo circuits). Each
//! felt is a hex string, big-endian, of a 32-byte little-endian value. This module reads them into the zkDSL guest's
//! witnesses.
//!
//! A 32-byte `auth_pub_seed` must be a 16-byte LMS identifier `I` padded with zeros. A primary non-tez asset of zero
//! (the wallet's "no primary asset") is replaced by [`NO_PRIMARY_ASSET`]: the statement requires a primary asset
//! that is not tez's, and the primary asset is a witness only, so any other value works for a tez-only transaction.

use crate::Streams;
use crate::hashes::{AUTH_DEPTH, LMOTS_P, LmsId, TREE_DEPTH, Value};
use crate::notes::{Input, LmsSignature, MAX_INPUTS, Output, PublicOutputs, Statement, TEZ};
use crate::shield::Shield;
use crate::transfer::Transfer;
use crate::unshield::{ChangeSlot, Unshield};

/// The primary asset a transaction without one names. No asset id is this value: tez is zero, and every other asset
/// id is `tzel_core::derive_asset_id`'s, a BLAKE2s digest truncated to 251 bits (host-side, not the proved Keccak
/// layer), whose last byte is below 8. The guest requires only that the primary asset is not tez's; in a tez-only
/// transaction no note names it.
pub const NO_PRIMARY_ASSET: Value = [0xff; 32];

/// A signature's felts: the randomizer `C`, then the 133 chain values.
const AUTH_SIG_FELTS: usize = 1 + LMOTS_P;

/// A parsed statement of any kind.
#[derive(Clone)]
pub enum Witness {
    Transfer(Transfer),
    Unshield(Unshield),
    Shield(Shield),
}

impl Statement for Witness {
    fn public_outputs(&self) -> PublicOutputs {
        match self {
            Self::Transfer(t) => t.public_outputs(),
            Self::Unshield(u) => u.public_outputs(),
            Self::Shield(s) => s.public_outputs(),
        }
    }

    fn check(&self) -> Result<PublicOutputs, crate::notes::Invalid> {
        match self {
            Self::Transfer(t) => t.check(),
            Self::Unshield(u) => u.check(),
            Self::Shield(s) => s.check(),
        }
    }

    fn streams(&self) -> Streams {
        match self {
            Self::Transfer(t) => t.streams(),
            Self::Unshield(u) => u.streams(),
            Self::Shield(s) => s.streams(),
        }
    }
}

/// Parse a felt: `0x`-prefixed (or bare) big-endian hex of at most 64 digits, as 32 bytes little-endian.
pub fn parse_hex_felt(s: &str) -> Result<Value, String> {
    let t = s.trim();
    let body = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    if body.len() > 64 {
        return Err(format!("felt hex string too long ({} > 64): {s}", body.len()));
    }
    let padded = format!("{body:0>64}");
    let mut le = [0u8; 32];
    for i in 0..32 {
        let byte = &padded[2 * i..2 * i + 2];
        le[31 - i] = u8::from_str_radix(byte, 16).map_err(|e| format!("invalid hex in {s}: {e}"))?;
    }
    Ok(le)
}

/// A cursor over an argument list.
struct Felts {
    felts: Vec<Value>,
    pos: usize,
}

impl Felts {
    fn parse(args: &[String]) -> Result<Self, String> {
        let felts = args.iter().map(|s| parse_hex_felt(s)).collect::<Result<_, _>>()?;
        Ok(Self { felts, pos: 0 })
    }

    fn value(&mut self) -> Result<Value, String> {
        let v = *self.felts.get(self.pos).ok_or("argument list too short")?;
        self.pos += 1;
        Ok(v)
    }

    fn u64(&mut self) -> Result<u64, String> {
        let v = self.value()?;
        if v[8..].iter().any(|&b| b != 0) {
            return Err(format!("felt does not fit in u64: {}", hex(&v)));
        }
        Ok(u64::from_le_bytes(v[..8].try_into().expect("8 bytes")))
    }

    fn id(&mut self) -> Result<LmsId, String> {
        lms_id(&self.value()?)
    }

    fn values(&mut self, n: usize) -> Result<Vec<Value>, String> {
        (0..n).map(|_| self.value()).collect()
    }

    /// Checks the list's first felt, the length of the rest, is `expected`, and that the list has that length.
    fn expect_len(&mut self, expected: usize) -> Result<(), String> {
        if self.felts.len() != expected + 1 {
            return Err(format!(
                "args length mismatch: got {}, expected {}",
                self.felts.len(),
                expected + 1
            ));
        }
        let declared = self.u64()?;
        if declared != expected as u64 {
            return Err(format!("declared length mismatch: got {declared}, expected {expected}"));
        }
        Ok(())
    }
}

fn hex(v: &[u8]) -> String {
    v.iter().rev().map(|b| format!("{b:02x}")).collect()
}

/// The LMS identifier an `auth_pub_seed` holds, which must be `I` padded with 16 zero bytes.
pub fn lms_id(auth_pub_seed: &Value) -> Result<LmsId, String> {
    if auth_pub_seed[16..].iter().any(|&b| b != 0) {
        return Err("auth_pub_seed is not a zero-padded 16-byte LMS identifier".into());
    }
    Ok(auth_pub_seed[..16].try_into().expect("16 bytes"))
}

fn primary(asset: Value) -> Value {
    if asset == TEZ { NO_PRIMARY_ASSET } else { asset }
}

/// The inputs' felts: `n` heads of 9 (`nf, nk_spend, auth_root, auth_pub_seed, auth_idx, d_j, v, rseed, pos`), the
/// commitment paths, the LMS paths, the signatures, the assets. Returns the inputs and their claimed nullifiers.
fn inputs(f: &mut Felts, n: usize) -> Result<(Vec<Input>, Vec<Value>), String> {
    let mut inputs = Vec::with_capacity(n);
    let mut nfs = Vec::with_capacity(n);
    for _ in 0..n {
        nfs.push(f.value()?);
        let nk_spend = f.value()?;
        let auth_root = f.value()?;
        let auth_id = f.id()?;
        let q = u32::try_from(f.u64()?).map_err(|_| "auth_idx out of range")?;
        let d_j = f.value()?;
        let v = f.u64()?;
        let rseed = f.value()?;
        let pos = f.u64()?;
        inputs.push(Input {
            nk_spend,
            auth_root,
            auth_id,
            d_j,
            v,
            rseed,
            asset: TEZ,
            pos,
            cm_siblings: vec![],
            sig: LmsSignature {
                q,
                c: [0; 32],
                y: vec![],
                siblings: vec![],
            },
        });
    }
    for inp in &mut inputs {
        inp.cm_siblings = f.values(TREE_DEPTH)?;
    }
    for inp in &mut inputs {
        inp.sig.siblings = f.values(AUTH_DEPTH)?;
    }
    for inp in &mut inputs {
        inp.sig.c = f.value()?;
        inp.sig.y = f.values(LMOTS_P)?;
    }
    for inp in &mut inputs {
        inp.asset = f.value()?;
    }
    for (inp, nf) in inputs.iter().zip(&nfs) {
        if &inp.nullifier() != nf {
            return Err("an input's nullifier does not match its note".into());
        }
    }
    Ok((inputs, nfs))
}

/// An output's felts after any leading ones: `d_j, v, rseed, auth_root, auth_pub_seed, nk_tag, memo_ct_hash, asset`.
fn output_tail(f: &mut Felts) -> Result<Output, String> {
    Ok(Output {
        d_j: f.value()?,
        v: f.u64()?,
        rseed: f.value()?,
        auth_root: f.value()?,
        auth_id: f.id()?,
        nk_tag: f.value()?,
        memo_ct_hash: f.value()?,
        asset: f.value()?,
    })
}

fn input_count(f: &Felts) -> Result<usize, String> {
    let n = f.felts.get(1).ok_or("argument list too short")?;
    let n = u64::from_le_bytes(n[..8].try_into().expect("8 bytes"));
    if n == 0 || n > MAX_INPUTS as u64 {
        return Err(format!("invalid n_inputs: {n}"));
    }
    Ok(n as usize)
}

/// The felts of one input: its head, its two paths, its signature, its asset.
const PER_INPUT: usize = 9 + TREE_DEPTH + AUTH_DEPTH + AUTH_SIG_FELTS + 1;

/// A transfer: `len, n, auth_domain, root, fee`, the inputs, four outputs (`cm` then [`output_tail`]), the primary
/// asset.
pub fn parse_transfer_args(args: &[String]) -> Result<Witness, String> {
    let mut f = Felts::parse(args)?;
    let n = input_count(&f)?;
    f.expect_len(4 + n * PER_INPUT + 9 * 4 + 1)?;
    f.u64()?;
    let auth_domain = f.value()?;
    let root = f.value()?;
    let fee = f.u64()?;
    let (inputs, _) = inputs(&mut f, n)?;
    let mut outputs: [Output; 4] = Default::default();
    for out in &mut outputs {
        let cm = f.value()?;
        *out = output_tail(&mut f)?;
        if out.cm() != cm {
            return Err("an output's commitment does not match its note".into());
        }
    }
    let primary_non_tez_asset = primary(f.value()?);
    Ok(Witness::Transfer(Transfer {
        auth_domain,
        root,
        fee,
        primary_non_tez_asset,
        inputs,
        outputs,
    }))
}

/// An unshield: `len, n, auth_domain, root, v_pub, fee, recipient`, the inputs, two change slots (`has_change` then
/// [`output_tail`]), the fee note ([`output_tail`]), `asset_pub`, the primary asset.
pub fn parse_unshield_args(args: &[String]) -> Result<Witness, String> {
    let mut f = Felts::parse(args)?;
    let n = input_count(&f)?;
    f.expect_len(6 + n * PER_INPUT + 9 + 9 + 8 + 2)?;
    f.u64()?;
    let auth_domain = f.value()?;
    let root = f.value()?;
    let v_pub = f.u64()?;
    let fee = f.u64()?;
    let recipient = f.value()?;
    let (inputs, _) = inputs(&mut f, n)?;
    let mut change: [ChangeSlot; 2] = Default::default();
    for slot in &mut change {
        slot.has_change = match f.u64()? {
            0 => false,
            1 => true,
            h => return Err(format!("has_change must be 0 or 1, not {h}")),
        };
        slot.note = output_tail(&mut f)?;
    }
    let fee_note = output_tail(&mut f)?;
    let asset_pub = f.value()?;
    let primary_non_tez_asset = primary(f.value()?);
    Ok(Witness::Unshield(Unshield {
        auth_domain,
        root,
        v_pub,
        asset_pub,
        fee,
        recipient,
        primary_non_tez_asset,
        inputs,
        change,
        fee_note,
    }))
}

/// A shield: `len, auth_domain, pubkey_hash, v_note, fee, producer_fee, cm_new, cm_producer, memo_ct_hash,
/// producer_memo_ct_hash, auth_root, auth_pub_seed, nk_tag, d_j, rseed, blind, auth_idx`, the signature, the LMS
/// path, `producer_auth_root, producer_auth_pub_seed, producer_nk_tag, producer_d_j, producer_rseed, asset_new,
/// asset_producer`.
pub fn parse_shield_args(args: &[String]) -> Result<Witness, String> {
    let mut f = Felts::parse(args)?;
    f.expect_len(16 + AUTH_SIG_FELTS + AUTH_DEPTH + 5 + 2)?;
    let auth_domain = f.value()?;
    let pubkey_hash = f.value()?;
    let v_note = f.u64()?;
    let fee = f.u64()?;
    let producer_fee = f.u64()?;
    let cm_new = f.value()?;
    let cm_producer = f.value()?;
    let memo_ct_hash = f.value()?;
    let producer_memo_ct_hash = f.value()?;
    let auth_root = f.value()?;
    let auth_id = f.id()?;
    let nk_tag = f.value()?;
    let d_j = f.value()?;
    let rseed = f.value()?;
    let blind = f.value()?;
    let q = u32::try_from(f.u64()?).map_err(|_| "auth_idx out of range")?;
    let c = f.value()?;
    let y = f.values(LMOTS_P)?;
    let siblings = f.values(AUTH_DEPTH)?;
    let producer = Output {
        auth_root: f.value()?,
        auth_id: f.id()?,
        nk_tag: f.value()?,
        d_j: f.value()?,
        rseed: f.value()?,
        v: producer_fee,
        asset: TEZ,
        memo_ct_hash: producer_memo_ct_hash,
    };
    let asset_new = f.value()?;
    if f.value()? != TEZ {
        return Err("the producer's asset must be tez".into());
    }
    let note = Output {
        d_j,
        v: v_note,
        rseed,
        auth_root,
        auth_id,
        nk_tag,
        asset: asset_new,
        memo_ct_hash,
    };
    if note.cm() != cm_new || producer.cm() != cm_producer {
        return Err("a commitment does not match its note".into());
    }
    Ok(Witness::Shield(Shield {
        auth_domain,
        pubkey_hash,
        fee,
        note,
        blind,
        sig: LmsSignature { q, c, y, siblings },
        producer,
    }))
}

/// Parse the argument list of the statement `kind` (`hashes::kind`).
pub fn parse_args(kind: u8, args: &[String]) -> Result<Witness, String> {
    match kind {
        crate::hashes::kind::TRANSFER => parse_transfer_args(args),
        crate::hashes::kind::UNSHIELD => parse_unshield_args(args),
        crate::hashes::kind::SHIELD => parse_shield_args(args),
        _ => Err(format!("unknown statement kind {kind}")),
    }
}
