//! Token assets of the Tezos X zone: ERC-20 tokens of the EVM runtime and
//! FA2 tokens of the Michelson runtime, held in the zone's vaults
//! (`specs/tezosx-detailed.md` §6–7).
//!
//! An asset is a token and an exponent `k`: its notes, pools and claims
//! count units of `10^k` base units of the token, and
//! `asset_id = H("tzel:asset:" || token_ref ";k=" k)`. Two exponents of one
//! token are two assets.
//!
//! The wallet holds no key of a public account: like tez deposits, the vault
//! calls here are printed for the user to sign and send (`cast send` for the
//! ERC-20 vault, `octez-client transfer` for the FA2 vault).

use serde::Serialize;
use tzel_services::F;

/// Largest exponent: `(2^64 - 1) · 10^57 < 2^256`, so a payout in base units
/// always fits a `uint256` or a `nat` word.
pub(crate) const K_MAX: u8 = 57;

/// The zone's ERC-20 vault (§6.1), in the EVM runtime's system range.
pub(crate) const ERC20_VAULT: &str = "0xff00000000000000000000000000000000000020";

/// The zone's FA2 vault (§6.1): the KT1 of `BLAKE2b-160("tzel:fa2-vault:v1")`.
pub(crate) const FA2_VAULT: &str = "KT1TFoKCSiXprwLDx6cSsvtZmzuADgbkpkUP";

/// The decimals a unit of an asset should have when the wallet recommends
/// an exponent: an 18-decimal token gets `k = 12`, so a unit is 10^-6 token
/// and a note holds up to about 1.8·10^13 tokens.
pub(crate) const RECOMMENDED_UNIT_DECIMALS: u8 = 6;

/// The runtime a token lives in, where its claims are paid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Home {
    Tezos,
    Ethereum,
}

impl Home {
    /// The registry's tag (§6.2: 0 tezos, 1 ethereum).
    pub fn tag(self) -> u8 {
        match self {
            Home::Tezos => 0,
            Home::Ethereum => 1,
        }
    }

    /// The prefix of a recipient of this runtime (§7.1).
    pub fn recipient_prefix(self) -> &'static str {
        match self {
            Home::Tezos => "tezos:",
            Home::Ethereum => "ethereum:",
        }
    }
}

/// A token, as the zone names it (§6.2 `token_ref`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TokenRef {
    /// `ethereum:0x<40 lowercase hex>`.
    Erc20 { address: [u8; 20] },
    /// `tezos:<KT1>#<token_id>`, `token_id` canonical decimal below 2^256.
    Fa2 { contract: String, token_id: String },
}

impl TokenRef {
    /// Parse a token named by the user: `ethereum:0x…` or a bare `0x…`
    /// address (a mixed-case one must carry a valid EIP-55 checksum), or
    /// `tezos:KT1…#<id>` or a bare `KT1…#<id>` (a missing `#<id>` is refused:
    /// FA2 contracts may hold many tokens).
    pub fn parse(value: &str) -> Result<Self, String> {
        let value = value.trim();
        if let Some(rest) = value.strip_prefix("ethereum:") {
            return Self::parse_erc20(rest);
        }
        if value.starts_with("0x") || value.starts_with("0X") {
            return Self::parse_erc20(value);
        }
        let rest = value.strip_prefix("tezos:").unwrap_or(value);
        let (contract, token_id) = rest.split_once('#').ok_or_else(|| {
            format!(
                "an FA2 token is `tezos:KT1…#<token_id>` (or an ERC-20 is `ethereum:0x…`): {:?}",
                value
            )
        })?;
        let contract = tzel_services::validate_l1_ticketer_canonical(contract)
            .map_err(|e| format!("FA2 token contract: {e}"))?;
        let token_id = canonical_nat(token_id).map_err(|e| format!("FA2 token_id: {e}"))?;
        if nat_to_be32(&token_id).is_none() {
            return Err(format!("FA2 token_id {} is not below 2^256", token_id));
        }
        Ok(TokenRef::Fa2 { contract, token_id })
    }

    /// Parse a `token_ref` read from the zone: it must already be in the
    /// canonical form the zone writes.
    pub fn parse_canonical(value: &str) -> Result<Self, String> {
        let t = Self::parse(value)?;
        if t.canonical() != value {
            return Err(format!("token reference is not canonical: {:?}", value));
        }
        Ok(t)
    }

    fn parse_erc20(addr: &str) -> Result<Self, String> {
        let hex_part = addr
            .strip_prefix("0x")
            .or_else(|| addr.strip_prefix("0X"))
            .ok_or_else(|| format!("ERC-20 token must start with 0x: {:?}", addr))?;
        if hex_part.len() != 40 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("ERC-20 token must be 40 hex digits: {:?}", addr));
        }
        let has_lower = hex_part.bytes().any(|b| b.is_ascii_lowercase());
        let has_upper = hex_part.bytes().any(|b| b.is_ascii_uppercase());
        if has_lower && has_upper && !crate::zone::eip55_checksum_ok(hex_part) {
            return Err(format!(
                "ERC-20 token has a bad EIP-55 checksum (mistyped?): {:?}",
                addr
            ));
        }
        let mut address = [0u8; 20];
        hex::decode_to_slice(hex_part.to_ascii_lowercase(), &mut address)
            .map_err(|e| format!("ERC-20 token: {e}"))?;
        Ok(TokenRef::Erc20 { address })
    }

    /// The canonical `token_ref` string.
    pub fn canonical(&self) -> String {
        match self {
            TokenRef::Erc20 { address } => format!("ethereum:0x{}", hex::encode(address)),
            TokenRef::Fa2 { contract, token_id } => format!("tezos:{}#{}", contract, token_id),
        }
    }

    pub fn home(&self) -> Home {
        match self {
            TokenRef::Erc20 { .. } => Home::Ethereum,
            TokenRef::Fa2 { .. } => Home::Tezos,
        }
    }

    /// The `0x…` address of an ERC-20 token.
    fn evm_address(&self) -> Option<String> {
        match self {
            TokenRef::Erc20 { address } => Some(format!("0x{}", hex::encode(address))),
            TokenRef::Fa2 { .. } => None,
        }
    }
}

/// An asset of the zone: a token and its exponent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TokenAsset {
    pub token: TokenRef,
    pub k: u8,
}

impl TokenAsset {
    pub fn new(token: TokenRef, k: u8) -> Result<Self, String> {
        if k > K_MAX {
            return Err(format!("exponent k = {} is above K_MAX = {}", k, K_MAX));
        }
        Ok(TokenAsset { token, k })
    }

    /// Parse an `asset_ref`: `token_ref ";k=" k`.
    pub fn parse_ref(value: &str) -> Result<Self, String> {
        let value = value.trim();
        let (token, k) = value
            .rsplit_once(";k=")
            .ok_or_else(|| format!("an asset is `<token>;k=<exponent>`: {:?}", value))?;
        let k = parse_k(k)?;
        TokenAsset::new(TokenRef::parse(token)?, k)
    }

    /// `asset_ref = token_ref ";k=" dec(k)`.
    pub fn asset_ref(&self) -> String {
        format!("{};k={}", self.token.canonical(), self.k)
    }

    /// `asset_id = H("tzel:asset:" || asset_ref)`.
    pub fn asset_id(&self) -> F {
        tzel_services::derive_asset_id(&self.asset_ref())
    }

    pub fn home(&self) -> Home {
        self.token.home()
    }
}

/// An exponent as the user or the zone writes it: decimal, `0..=K_MAX`, no
/// leading zeros.
pub(crate) fn parse_k(value: &str) -> Result<u8, String> {
    let canonical = canonical_nat(value).map_err(|e| format!("exponent k: {e}"))?;
    if canonical != value {
        return Err(format!("exponent k must be canonical decimal: {:?}", value));
    }
    let k: u8 = canonical
        .parse()
        .map_err(|_| format!("exponent k = {} is above K_MAX = {}", canonical, K_MAX))?;
    if k > K_MAX {
        return Err(format!("exponent k = {} is above K_MAX = {}", k, K_MAX));
    }
    Ok(k)
}

/// The exponent the wallet recommends for a token of `decimals` decimals:
/// `max(0, decimals - 6)`, so a unit is at most 10^-6 token (capped at
/// `K_MAX`).
pub(crate) fn recommend_k(decimals: u8) -> u8 {
    decimals
        .saturating_sub(RECOMMENDED_UNIT_DECIMALS)
        .min(K_MAX)
}

// ═══════════════════════════════════════════════════════════════════════
// Amounts: base units are decimal strings (they can exceed u128)
// ═══════════════════════════════════════════════════════════════════════

/// A natural number in canonical decimal: digits only, no leading zeros
/// (`"0"` for zero).
pub(crate) fn canonical_nat(value: &str) -> Result<String, String> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("expected a decimal natural number: {:?}", value));
    }
    let trimmed = value.trim_start_matches('0');
    Ok(if trimmed.is_empty() {
        "0".into()
    } else {
        trimmed.into()
    })
}

/// A canonical decimal natural as a 32-byte big-endian word; `None` when it
/// is 2^256 or more.
pub(crate) fn nat_to_be32(value: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    for d in value.bytes() {
        if !d.is_ascii_digit() {
            return None;
        }
        let mut carry = u32::from(d - b'0');
        for byte in out.iter_mut().rev() {
            let x = u32::from(*byte) * 10 + carry;
            *byte = (x & 0xff) as u8;
            carry = x >> 8;
        }
        if carry != 0 {
            return None;
        }
    }
    Some(out)
}

/// A deposit of `amount` base units under exponent `k`, as the zone splits
/// it (§6.3): `amount = v · 10^k + r` with `r < 10^k`. The zone credits `v`
/// units, which must be in `1..=2^64 - 1`, and the vault refunds `r` base
/// units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DepositSplit {
    pub units: u64,
    /// The refund `r`, canonical decimal base units.
    pub refund: String,
}

pub(crate) fn split_deposit(amount: &str, k: u8) -> Result<DepositSplit, String> {
    let amount = canonical_nat(amount)?;
    if nat_to_be32(&amount).is_none() {
        return Err(format!("amount {} is not below 2^256", amount));
    }
    let k = usize::from(k);
    let (units, refund) = if amount.len() > k {
        amount.split_at(amount.len() - k)
    } else {
        ("0", amount.as_str())
    };
    let units: u64 = canonical_nat(units)?.parse().map_err(|_| {
        format!(
            "{} base units are more than 2^64 - 1 units of 10^{}: deposit less, or use a \
             larger exponent k",
            amount, k
        )
    })?;
    if units == 0 {
        return Err(format!(
            "{} base units are less than one unit (10^{} base units)",
            amount, k
        ));
    }
    let refund = if refund.is_empty() { "0" } else { refund };
    Ok(DepositSplit {
        units,
        refund: canonical_nat(refund)?,
    })
}

/// What a claim of `units` pays, in base units: `units · 10^k`.
pub(crate) fn units_to_base(units: u128, k: u8) -> String {
    if units == 0 {
        return "0".into();
    }
    format!("{}{}", units, "0".repeat(usize::from(k)))
}

/// Base units from a token amount with a decimal point (`"1.5"`) and the
/// token's `decimals`.
pub(crate) fn token_amount_to_base(value: &str, decimals: u8) -> Result<String, String> {
    let value = value.trim();
    let (int, frac) = value.split_once('.').unwrap_or((value, ""));
    let int = if int.is_empty() { "0" } else { int };
    if !frac.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("not a decimal amount: {:?}", value));
    }
    let frac = frac.trim_end_matches('0');
    if frac.len() > usize::from(decimals) {
        return Err(format!(
            "{} has more than the token's {} decimals",
            value, decimals
        ));
    }
    let digits = format!(
        "{}{}{}",
        int,
        frac,
        "0".repeat(usize::from(decimals) - frac.len())
    );
    canonical_nat(&digits).map_err(|_| format!("not a decimal amount: {:?}", value))
}

/// Base units as a token amount, with `decimals` decimals (trailing zeros
/// dropped).
pub(crate) fn format_base(base: &str, decimals: u8) -> String {
    let d = usize::from(decimals);
    if d == 0 {
        return base.to_string();
    }
    let padded = format!("{:0>width$}", base, width = d + 1);
    let (int, frac) = padded.split_at(padded.len() - d);
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() {
        int.to_string()
    } else {
        format!("{}.{}", int, frac)
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The zone's asset registry (§6.2)
// ═══════════════════════════════════════════════════════════════════════

/// Decode `/tzel/state/asset/<id>`: RLP `[home:u8, token_ref:bytes, k:u8]`.
/// The record must be consistent: its home is its token's, and the id it is
/// stored at is the one its `asset_ref` derives (a node cannot relabel an
/// asset).
pub(crate) fn decode_asset_record(id: &F, bytes: &[u8]) -> Result<TokenAsset, String> {
    let decode = || -> Result<(u8, Vec<u8>, u8), rlp::DecoderError> {
        let r = rlp::Rlp::new(bytes);
        if r.item_count()? != 3 {
            return Err(rlp::DecoderError::RlpIncorrectListLen);
        }
        Ok((r.val_at(0)?, r.val_at(1)?, r.val_at(2)?))
    };
    let what = format!("asset record {}", hex::encode(id));
    let (home, token_ref, k) = decode().map_err(|e| format!("{what}: {e}"))?;
    let token_ref =
        String::from_utf8(token_ref).map_err(|_| format!("{what}: token_ref is not UTF-8"))?;
    let token = TokenRef::parse_canonical(&token_ref).map_err(|e| format!("{what}: {e}"))?;
    let asset = TokenAsset::new(token, k).map_err(|e| format!("{what}: {e}"))?;
    if asset.home().tag() != home {
        return Err(format!(
            "{what}: home runtime {} does not match {}",
            home, token_ref
        ));
    }
    if asset.asset_id() != *id {
        return Err(format!(
            "{what}: stored under an id that {} does not derive",
            asset.asset_ref()
        ));
    }
    Ok(asset)
}

#[cfg(test)]
pub(crate) fn encode_asset_record(asset: &TokenAsset) -> Vec<u8> {
    let mut s = rlp::RlpStream::new_list(3);
    s.append(&asset.home().tag());
    s.append(&asset.token.canonical().into_bytes());
    s.append(&asset.k);
    s.out().to_vec()
}

// ═══════════════════════════════════════════════════════════════════════
// Unshield recipients of a token (§7.4)
// ═══════════════════════════════════════════════════════════════════════

/// A token unshield leaves a claim that only the token's home vault pays:
/// the recipient (in the zone's canonical form) must be of that runtime.
pub(crate) fn check_home_runtime(asset: &TokenAsset, recipient: &str) -> Result<(), String> {
    let home = asset.home();
    if recipient.starts_with(home.recipient_prefix()) {
        return Ok(());
    }
    Err(format!(
        "{} is a token of the {} runtime: its unshield must go to a `{}` recipient (the claim is \
         paid by that runtime's vault), not {}",
        asset.asset_ref(),
        match home {
            Home::Tezos => "Michelson",
            Home::Ethereum => "EVM",
        },
        home.recipient_prefix(),
        recipient
    ))
}

/// A recipient's claim of an asset is capped at `2^64 - 1` units (§7.4): an
/// unshield of `amount` units onto an `existing` claim beyond that is
/// refused by the zone.
pub(crate) fn check_claim_cap(existing: u128, amount: u64) -> Result<(), String> {
    if existing.saturating_add(u128::from(amount)) <= u128::from(u64::MAX) {
        return Ok(());
    }
    Err(format!(
        "the recipient already has a claim of {} units of this asset: {} more would pass the \
         zone's cap of 2^64 - 1 units per recipient; claim it first (`tzel-wallet claim`)",
        existing, amount
    ))
}

/// The address a vault's `claim` names, from a recipient in the zone's form.
fn recipient_address(recipient: &str) -> Result<&str, String> {
    recipient
        .strip_prefix("ethereum:")
        .or_else(|| recipient.strip_prefix("tezos:"))
        .ok_or_else(|| format!("not a zone recipient: {:?}", recipient))
}

// ═══════════════════════════════════════════════════════════════════════
// Vault calls
// ═══════════════════════════════════════════════════════════════════════

/// A call to sign and send, in one runtime or the other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "runtime", rename_all = "lowercase")]
pub(crate) enum VaultCall {
    /// An EVM transaction: `to`, the function signature and its arguments
    /// (as `cast` takes them), and the ABI calldata.
    Ethereum {
        what: String,
        to: String,
        signature: String,
        args: Vec<String>,
        calldata: String,
    },
    /// A Michelson transaction of 0 tez: `to`, the entrypoint and its
    /// argument in Michelson, and the storage limit to set by hand, if any
    /// (see [`VAULT_STORAGE_LIMIT`]).
    Tezos {
        what: String,
        to: String,
        entrypoint: String,
        arg: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        storage_limit: Option<u32>,
    },
}

/// Storage limit, in bytes, of a call to the FA2 vault. The zone charges the
/// keys a vault call creates in TzEL's state (a pool, a claim, an asset's
/// record) to the gateway's caller as delegated storage, which
/// `octez-client`'s simulation does not count: its estimate is too low and
/// the operation fails. 2,000 bytes cover any one vault call (at most 0.5 tez
/// at 250 mutez per byte, within the `--burn-cap 1` printed with it); only
/// the storage used is burned.
pub(crate) const VAULT_STORAGE_LIMIT: u32 = 2_000;

impl VaultCall {
    pub fn what(&self) -> &str {
        match self {
            VaultCall::Ethereum { what, .. } | VaultCall::Tezos { what, .. } => what,
        }
    }

    /// The command that sends it: `cast send` (add your key options) or
    /// `octez-client transfer` from `source` (an alias or address; add `-E`
    /// for the zone's Michelson endpoint). Every value in it is quoted for a
    /// POSIX shell.
    pub fn command(&self, rpc_url: &str, source: Option<&str>) -> String {
        match self {
            VaultCall::Ethereum {
                to,
                signature,
                args,
                ..
            } => {
                let mut s = format!(
                    "cast send --rpc-url {} {} {}",
                    sh_quote(rpc_url),
                    sh_quote(to),
                    sh_quote(signature)
                );
                for a in args {
                    s.push(' ');
                    s.push_str(&sh_quote(a));
                }
                s
            }
            VaultCall::Tezos {
                to,
                entrypoint,
                arg,
                storage_limit,
                ..
            } => {
                let mut s = format!(
                    "octez-client transfer 0 from {} to {} --entrypoint {} --arg {} --burn-cap 1",
                    source
                        .map(sh_quote)
                        .unwrap_or_else(|| "<your account>".into()),
                    sh_quote(to),
                    sh_quote(entrypoint),
                    sh_quote(arg)
                );
                if let Some(limit) = storage_limit {
                    s.push_str(&format!(" --storage-limit {limit}"));
                }
                s
            }
        }
    }
}

/// Michelson calls from `source` as one `octez-client multiple transfers`
/// command: one operation, applied in full or not at all. Non-Michelson
/// calls are left out.
pub(crate) fn batch_command(calls: &[VaultCall], source: Option<&str>) -> String {
    let transfers: Vec<serde_json::Value> = calls
        .iter()
        .filter_map(|c| match c {
            VaultCall::Tezos {
                to,
                entrypoint,
                arg,
                storage_limit,
                ..
            } => {
                let mut t = serde_json::json!({
                    "destination": to,
                    "amount": "0",
                    "entrypoint": entrypoint,
                    "arg": arg,
                });
                if let Some(limit) = storage_limit {
                    // `octez-client` reads it as a string (a `z`).
                    t["storage-limit"] = serde_json::Value::String(limit.to_string());
                }
                Some(t)
            }
            VaultCall::Ethereum { .. } => None,
        })
        .collect();
    format!(
        "octez-client multiple transfers from {} using {} --burn-cap 1",
        source
            .map(sh_quote)
            .unwrap_or_else(|| "<your account>".into()),
        sh_quote(&serde_json::Value::Array(transfers).to_string())
    )
}

/// `value` as one word of a POSIX shell command line: as is when it has
/// only characters no shell treats specially, else in single quotes (a
/// quote inside written `'\''`).
pub(crate) fn sh_quote(value: &str) -> String {
    let plain = !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.,/:=@%+".contains(&b));
    if plain {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

/// The 4-byte selector of a Solidity function signature.
pub(crate) fn selector(signature: &str) -> [u8; 4] {
    use sha3::Digest;
    let h = sha3::Keccak256::digest(signature.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

/// An ABI argument: every one the vaults take is a static 32-byte word.
pub(crate) enum AbiWord<'a> {
    Address(&'a str),
    Uint(&'a str),
    Bytes32(&'a [u8; 32]),
}

pub(crate) fn abi_calldata(signature: &str, words: &[AbiWord<'_>]) -> Result<String, String> {
    let mut out = selector(signature).to_vec();
    for w in words {
        let mut word = [0u8; 32];
        match w {
            AbiWord::Address(a) => {
                let hex_part = a.strip_prefix("0x").unwrap_or(a);
                hex::decode_to_slice(hex_part, &mut word[12..])
                    .map_err(|e| format!("address {:?}: {}", a, e))?;
            }
            AbiWord::Uint(n) => {
                word = nat_to_be32(n).ok_or_else(|| format!("{} is not below 2^256", n))?;
            }
            AbiWord::Bytes32(b) => word = **b,
        }
        out.extend_from_slice(&word);
    }
    Ok(format!("0x{}", hex::encode(out)))
}

fn evm_call(
    what: &str,
    to: &str,
    signature: &str,
    words: &[AbiWord<'_>],
) -> Result<VaultCall, String> {
    let args = words
        .iter()
        .map(|w| match w {
            AbiWord::Address(a) => a.to_string(),
            AbiWord::Uint(n) => n.to_string(),
            AbiWord::Bytes32(b) => format!("0x{}", hex::encode(b)),
        })
        .collect();
    Ok(VaultCall::Ethereum {
        what: what.into(),
        to: to.into(),
        signature: signature.into(),
        args,
        calldata: abi_calldata(signature, words)?,
    })
}

/// A Michelson call; one to the FA2 vault gets [`VAULT_STORAGE_LIMIT`].
fn tezos_call(what: &str, to: &str, entrypoint: &str, arg: String) -> VaultCall {
    VaultCall::Tezos {
        what: what.into(),
        to: to.into(),
        entrypoint: entrypoint.into(),
        arg,
        storage_limit: (to == FA2_VAULT).then_some(VAULT_STORAGE_LIMIT),
    }
}

pub(crate) const ERC20_APPROVE: &str = "approve(address,uint256)";
pub(crate) const VAULT_REGISTER: &str = "register(address,uint8)";
pub(crate) const VAULT_DEPOSIT: &str = "deposit(address,uint8,uint256,bytes32)";
pub(crate) const VAULT_CLAIM: &str = "claim(address,uint8,address)";
pub(crate) const VAULT_CLAIM_TO: &str = "claimTo(address,uint8,address)";

/// The vault's `register` call (optional: a deposit registers too).
pub(crate) fn register_calls(asset: &TokenAsset) -> Result<Vec<VaultCall>, String> {
    let k = asset.k.to_string();
    Ok(match &asset.token {
        TokenRef::Erc20 { .. } => {
            let token = asset.token.evm_address().unwrap_or_default();
            vec![evm_call(
                "register the asset",
                ERC20_VAULT,
                VAULT_REGISTER,
                &[AbiWord::Address(&token), AbiWord::Uint(&k)],
            )?]
        }
        TokenRef::Fa2 { contract, token_id } => vec![tezos_call(
            "register the asset",
            FA2_VAULT,
            "register",
            format!("Pair \"{}\" (Pair {} {})", contract, token_id, k),
        )],
    })
}

/// The calls of a deposit of `amount` base units into pool `pubkey_hash`:
/// let the vault take the tokens (ERC-20 `approve`, FA2 `update_operators`
/// by `owner`, the depositing account), then the vault's `deposit`; for FA2,
/// the operator is removed again afterwards.
pub(crate) fn deposit_calls(
    asset: &TokenAsset,
    amount: &str,
    pubkey_hash: &F,
    owner: Option<&str>,
) -> Result<Vec<VaultCall>, String> {
    let amount = canonical_nat(amount)?;
    let k = asset.k.to_string();
    Ok(match &asset.token {
        TokenRef::Erc20 { .. } => {
            let token = asset.token.evm_address().unwrap_or_default();
            vec![
                evm_call(
                    "let the vault take the tokens",
                    &token,
                    ERC20_APPROVE,
                    &[AbiWord::Address(ERC20_VAULT), AbiWord::Uint(&amount)],
                )?,
                evm_call(
                    "deposit into the pool",
                    ERC20_VAULT,
                    VAULT_DEPOSIT,
                    &[
                        AbiWord::Address(&token),
                        AbiWord::Uint(&k),
                        AbiWord::Uint(&amount),
                        AbiWord::Bytes32(pubkey_hash),
                    ],
                )?,
            ]
        }
        TokenRef::Fa2 { contract, token_id } => {
            let owner = owner.ok_or(
                "an FA2 deposit needs --source, the tz1/tz2/tz3 account the tokens come from",
            )?;
            let operator = |side: &str| {
                format!(
                    "{{ {} (Pair \"{}\" (Pair \"{}\" {})) }}",
                    side, owner, FA2_VAULT, token_id
                )
            };
            vec![
                tezos_call(
                    "let the vault take the tokens",
                    contract,
                    "update_operators",
                    operator("Left"),
                ),
                tezos_call(
                    "deposit into the pool",
                    FA2_VAULT,
                    "deposit",
                    format!(
                        "Pair \"{}\" (Pair {} (Pair {} (Pair {} 0x{})))",
                        contract,
                        token_id,
                        k,
                        amount,
                        hex::encode(pubkey_hash)
                    ),
                ),
                tezos_call(
                    "remove the vault as operator again",
                    contract,
                    "update_operators",
                    operator("Right"),
                ),
            ]
        }
    })
}

/// The vault's `claim` call, which pays `recipient`'s claim of the asset.
/// Anyone may send it.
pub(crate) fn claim_call(asset: &TokenAsset, recipient: &str) -> Result<VaultCall, String> {
    check_home_runtime(asset, recipient)?;
    let address = recipient_address(recipient)?;
    let k = asset.k.to_string();
    Ok(match &asset.token {
        TokenRef::Erc20 { .. } => {
            let token = asset.token.evm_address().unwrap_or_default();
            evm_call(
                "pay the claim",
                ERC20_VAULT,
                VAULT_CLAIM,
                &[
                    AbiWord::Address(&token),
                    AbiWord::Uint(&k),
                    AbiWord::Address(address),
                ],
            )?
        }
        TokenRef::Fa2 { contract, token_id } => tezos_call(
            "pay the claim",
            FA2_VAULT,
            "claim",
            format!(
                "Pair \"{}\" (Pair {} (Pair {} \"{}\"))",
                contract, token_id, k, address
            ),
        ),
    })
}

/// The vault's `claimTo` (ERC-20) or `%claim_to` (FA2) call, which pays
/// `recipient`'s claim of the asset to `to` instead: for a recipient the
/// token refuses to pay (a blocklist, a contract it cannot send to). The
/// vault asks the zone for the claim of the call's sender, so only
/// `recipient` itself can send it: the call names no recipient.
pub(crate) fn claim_to_call(
    asset: &TokenAsset,
    recipient: &str,
    to: &str,
) -> Result<VaultCall, String> {
    check_home_runtime(asset, recipient)?;
    let k = asset.k.to_string();
    let to = to.trim();
    Ok(match &asset.token {
        TokenRef::Erc20 { .. } => {
            let hex_part = to
                .strip_prefix("ethereum:")
                .unwrap_or(to)
                .strip_prefix("0x")
                .filter(|h| h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or_else(|| {
                    format!("--to must be an EVM address, 0x and 40 hex digits: {to:?}")
                })?;
            let to = format!("0x{}", hex_part.to_ascii_lowercase());
            if to == ERC20_VAULT {
                return Err("--to must not be the vault itself".into());
            }
            let token = asset.token.evm_address().unwrap_or_default();
            evm_call(
                "pay the claim to another address (send it from the recipient's account)",
                ERC20_VAULT,
                VAULT_CLAIM_TO,
                &[
                    AbiWord::Address(&token),
                    AbiWord::Uint(&k),
                    AbiWord::Address(&to),
                ],
            )?
        }
        TokenRef::Fa2 { contract, token_id } => {
            let bare = to.strip_prefix("tezos:").unwrap_or(to);
            let canonical = tzel_services::l1_address::parse_l1_contract(bare)
                .map(|(_, c)| c)
                .filter(|c| c == bare)
                .ok_or_else(|| format!("--to must be a Tezos address (tz1/tz2/tz3/KT1): {to:?}"))?;
            tezos_call(
                "pay the claim to another address (send it from the recipient's account)",
                FA2_VAULT,
                "claim_to",
                format!(
                    "Pair \"{}\" (Pair {} (Pair {} \"{}\"))",
                    contract, token_id, k, canonical
                ),
            )
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const USDC: &str = "ethereum:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
    const FA2: &str = "tezos:KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi#7";

    #[test]
    fn token_refs_parse_to_the_canonical_form() {
        for (input, canonical) in [
            (USDC, USDC),
            ("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", USDC),
            // EIP-55 form of the same address.
            ("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", USDC),
            ("0XA0B86991C6218B36C1D19D4A2E9EB0CE3606EB48", USDC),
            (FA2, FA2),
            ("KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi#007", FA2),
            (" tezos:KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi#7 ", FA2),
        ] {
            assert_eq!(
                TokenRef::parse(input).expect(input).canonical(),
                canonical,
                "{input}"
            );
        }
        for bad in [
            // Bad EIP-55 checksum.
            "0xa0B86991c6218b36c1d19D4a2e9Eb0cE3606eB48".to_string(),
            "0xa0b8".into(),
            // FA2 without a token id.
            "tezos:KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi".into(),
            // An implicit account is not a token contract.
            "tezos:tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx#0".into(),
            "tezos:KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi#-1".into(),
            "tezos:KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi#".into(),
            // token_id = 2^256.
            format!(
                "tezos:KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi#{}",
                "115792089237316195423570985008687907853269984665640564039457584007913129639936"
            ),
        ] {
            assert!(TokenRef::parse(&bad).is_err(), "{bad}");
        }
        // 2^256 - 1 is a valid token id.
        assert!(TokenRef::parse(
            "KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi#\
             115792089237316195423570985008687907853269984665640564039457584007913129639935"
        )
        .is_ok());
        // The zone's own records must already be canonical.
        assert!(TokenRef::parse_canonical(FA2).is_ok());
        assert!(
            TokenRef::parse_canonical("tezos:KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi#07").is_err()
        );
        assert!(
            TokenRef::parse_canonical("ethereum:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48")
                .is_err()
        );
        assert_eq!(TokenRef::parse(USDC).unwrap().home(), Home::Ethereum);
        assert_eq!(TokenRef::parse(FA2).unwrap().home(), Home::Tezos);
    }

    /// `asset_id = H("tzel:asset:" || token_ref ";k=" k)` (§6.2), with core's
    /// `derive_asset_id`; the exponent is part of the asset.
    #[test]
    fn asset_ids_derive_from_the_asset_ref_with_its_exponent() {
        let usdc = TokenAsset::new(TokenRef::parse(USDC).unwrap(), 0).unwrap();
        assert_eq!(usdc.asset_ref(), format!("{USDC};k=0"));
        let mut preimage = b"tzel:asset:".to_vec();
        preimage.extend_from_slice(format!("{USDC};k=0").as_bytes());
        assert_eq!(usdc.asset_id(), tzel_services::hash(&preimage));
        // Pinned vectors, computed independently (BLAKE2s-256 of
        // "tzel:asset:" || asset_ref, top 5 bits cleared).
        assert_eq!(
            hex::encode(usdc.asset_id()),
            "2f1949f271b424801fddac244500d8ea20ecf754c8259cb8375e1036f02b7c01",
            "ethereum:0xa0b8…eb48;k=0"
        );
        let fa2 = TokenAsset::parse_ref(&format!("{FA2};k=12")).unwrap();
        assert_eq!(fa2.asset_ref(), format!("{FA2};k=12"));
        assert_eq!(
            hex::encode(fa2.asset_id()),
            "474c9baca60bd270262d83c91ce5c9f49f0b7516078b9174d4ab4eae2b093407",
            "tezos:KT1BEq…fDLi#7;k=12"
        );
        // A different k is a different asset; neither is tez, and neither
        // is the k-less id of the retired rule.
        let usdc_k1 = TokenAsset::new(usdc.token.clone(), 1).unwrap();
        assert_ne!(usdc.asset_id(), usdc_k1.asset_id());
        assert_ne!(usdc.asset_id(), tzel_services::ASSET_TEZ);
        assert_ne!(usdc.asset_id(), tzel_services::derive_asset_id(USDC));
        // Ids are canonical felts.
        assert_eq!(fa2.asset_id()[31] & 0xf8, 0);
        // The ref parses back from user forms.
        assert_eq!(
            TokenAsset::parse_ref("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48;k=0").unwrap(),
            usdc
        );
        for bad in [
            USDC.to_string(),
            format!("{USDC};k=58"),
            format!("{USDC};k=012"),
            format!("{USDC};k="),
            format!("{USDC};k=-1"),
        ] {
            assert!(TokenAsset::parse_ref(&bad).is_err(), "{bad}");
        }
        assert!(TokenAsset::new(usdc.token.clone(), K_MAX).is_ok());
        assert!(TokenAsset::new(usdc.token.clone(), K_MAX + 1).is_err());
    }

    #[test]
    fn the_recommended_exponent_keeps_six_decimals() {
        assert_eq!(recommend_k(18), 12);
        assert_eq!(recommend_k(8), 2);
        assert_eq!(recommend_k(6), 0);
        assert_eq!(recommend_k(0), 0);
        assert_eq!(recommend_k(255), K_MAX);
    }

    #[test]
    fn deposits_split_into_units_and_a_refund() {
        let s = split_deposit("1234567", 3).unwrap();
        assert_eq!(
            s,
            DepositSplit {
                units: 1234,
                refund: "567".into()
            }
        );
        let s = split_deposit("1000", 3).unwrap();
        assert_eq!(
            s,
            DepositSplit {
                units: 1,
                refund: "0".into()
            }
        );
        let s = split_deposit("0001500", 0).unwrap();
        assert_eq!(
            s,
            DepositSplit {
                units: 1500,
                refund: "0".into()
            }
        );
        // 1.5 tokens of 18 decimals at k = 12: 1_500_000 units.
        let s = split_deposit("1500000000000000001", 12).unwrap();
        assert_eq!(s.units, 1_500_000);
        assert_eq!(s.refund, "1");
        // Less than one unit.
        assert!(split_deposit("999", 3).is_err());
        assert!(split_deposit("0", 0).is_err());
        // Exactly u64::MAX units, then one more.
        let max = u64::MAX.to_string();
        assert_eq!(
            split_deposit(&format!("{max}999"), 3).unwrap().units,
            u64::MAX
        );
        assert!(split_deposit("18446744073709551616000", 3).is_err());
        // At K_MAX, up to (2^64 - 1)·10^57 + (10^57 - 1) < 2^256.
        let top = format!("{max}{}", "9".repeat(57));
        let s = split_deposit(&top, K_MAX).unwrap();
        assert_eq!(s.units, u64::MAX);
        assert_eq!(s.refund, "9".repeat(57));
        // 2^256 is refused whatever k.
        assert!(split_deposit(
            "115792089237316195423570985008687907853269984665640564039457584007913129639936",
            K_MAX
        )
        .is_err());
        assert!(split_deposit("12a", 0).is_err());
    }

    #[test]
    fn amounts_convert_between_units_tokens_and_base_units() {
        assert_eq!(units_to_base(0, 12), "0");
        assert_eq!(units_to_base(1_500_000, 12), "1500000000000000000");
        assert_eq!(units_to_base(7, 0), "7");
        // The largest claim at K_MAX still fits a uint256.
        let top = units_to_base(u128::from(u64::MAX), K_MAX);
        assert!(nat_to_be32(&top).is_some());
        assert_eq!(
            token_amount_to_base("1.5", 18).unwrap(),
            "1500000000000000000"
        );
        assert_eq!(token_amount_to_base("2", 6).unwrap(), "2000000");
        assert_eq!(token_amount_to_base("0.000001", 6).unwrap(), "1");
        assert_eq!(token_amount_to_base(".5", 1).unwrap(), "5");
        assert_eq!(token_amount_to_base("1.50", 1).unwrap(), "15");
        assert!(token_amount_to_base("0.0000001", 6).is_err());
        assert!(token_amount_to_base("1.x", 6).is_err());
        assert!(token_amount_to_base("-1", 6).is_err());
        assert_eq!(format_base("1500000000000000000", 18), "1.5");
        assert_eq!(format_base("1", 6), "0.000001");
        assert_eq!(format_base("2000000", 6), "2");
        assert_eq!(format_base("42", 0), "42");
        assert_eq!(format_base("0", 6), "0");
    }

    #[test]
    fn naturals_encode_as_big_endian_words() {
        assert_eq!(nat_to_be32("0"), Some([0; 32]));
        let mut one_k = [0u8; 32];
        one_k[30] = 0x03;
        one_k[31] = 0xe8;
        assert_eq!(nat_to_be32("1000"), Some(one_k));
        assert_eq!(
            nat_to_be32(
                "115792089237316195423570985008687907853269984665640564039457584007913129639935"
            ),
            Some([0xff; 32])
        );
        assert_eq!(
            nat_to_be32(
                "115792089237316195423570985008687907853269984665640564039457584007913129639936"
            ),
            None
        );
    }

    #[test]
    fn token_unshields_go_to_the_home_runtime() {
        let erc20 = TokenAsset::parse_ref(&format!("{USDC};k=0")).unwrap();
        let fa2 = TokenAsset::parse_ref(&format!("{FA2};k=0")).unwrap();
        let evm = "ethereum:0x1111111111111111111111111111111111111111";
        let tz = "tezos:tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx";
        assert!(check_home_runtime(&erc20, evm).is_ok());
        assert!(check_home_runtime(&fa2, tz).is_ok());
        let e = check_home_runtime(&erc20, tz).unwrap_err();
        assert!(e.contains("`ethereum:` recipient"), "{e}");
        assert!(check_home_runtime(&fa2, evm).is_err());
        // A claim call checks it too.
        assert!(claim_call(&fa2, evm).is_err());
    }

    #[test]
    fn claims_are_capped_per_recipient() {
        assert!(check_claim_cap(0, u64::MAX).is_ok());
        assert!(check_claim_cap(u128::from(u64::MAX) - 5, 5).is_ok());
        assert!(check_claim_cap(u128::from(u64::MAX) - 5, 6).is_err());
        assert!(check_claim_cap(1, u64::MAX).is_err());
        // A node reporting a claim above the cap cannot overflow the check.
        assert!(check_claim_cap(u128::MAX - 1, u64::MAX).is_err());
    }

    #[test]
    fn the_fa2_vault_is_the_kt1_of_its_seed() {
        let h = blake2b_simd::Params::new()
            .hash_length(20)
            .hash(b"tzel:fa2-vault:v1");
        assert_eq!(
            hex::encode(h.as_bytes()),
            "ccd3f24c3c3831d80662a2d4d06decac23bb7fba"
        );
        let (kind, canonical) = tzel_services::l1_address::parse_l1_contract(FA2_VAULT).unwrap();
        assert_eq!(kind, tzel_services::l1_address::L1Contract::Originated);
        assert_eq!(canonical, FA2_VAULT);
    }

    fn word(hex_word: &str) -> String {
        format!("{:0>64}", hex_word)
    }

    #[test]
    fn erc20_vault_calls_are_abi_encoded() {
        // The well-known ERC-20 selector checks the Keccak.
        assert_eq!(hex::encode(selector(ERC20_APPROVE)), "095ea7b3");
        let asset = TokenAsset::parse_ref(&format!("{USDC};k=12")).unwrap();
        let pkh = [0xab; 32];
        let calls = deposit_calls(&asset, "1500000000000000000", &pkh, None).unwrap();
        assert_eq!(calls.len(), 2);
        let VaultCall::Ethereum {
            to,
            signature,
            args,
            calldata,
            ..
        } = &calls[0]
        else {
            panic!("an ERC-20 deposit is EVM calls")
        };
        assert_eq!(to, "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48");
        assert_eq!(signature, ERC20_APPROVE);
        assert_eq!(
            args,
            &vec![ERC20_VAULT.to_string(), "1500000000000000000".into()]
        );
        assert_eq!(
            calldata,
            &format!(
                "0x095ea7b3{}{}",
                word("ff00000000000000000000000000000000000020"),
                word("14d1120d7b160000")
            )
        );
        let VaultCall::Ethereum {
            to,
            signature,
            args,
            calldata,
            ..
        } = &calls[1]
        else {
            panic!()
        };
        assert_eq!(to, ERC20_VAULT);
        assert_eq!(signature, "deposit(address,uint8,uint256,bytes32)");
        assert_eq!(
            args,
            &vec![
                "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48".to_string(),
                "12".into(),
                "1500000000000000000".into(),
                format!("0x{}", "ab".repeat(32)),
            ]
        );
        assert_eq!(
            calldata,
            &format!(
                "0x{}{}{}{}{}",
                hex::encode(selector(VAULT_DEPOSIT)),
                word("a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"),
                word("0c"),
                word("14d1120d7b160000"),
                "ab".repeat(32)
            )
        );
        assert_eq!(
            calls[1].command("http://n", None),
            format!(
                "cast send --rpc-url http://n {ERC20_VAULT} 'deposit(address,uint8,uint256,bytes32)' \
                 0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48 12 1500000000000000000 0x{}",
                "ab".repeat(32)
            )
        );

        let register = register_calls(&asset).unwrap();
        let VaultCall::Ethereum { calldata, .. } = &register[0] else {
            panic!()
        };
        assert_eq!(
            calldata,
            &format!(
                "0x{}{}{}",
                hex::encode(selector(VAULT_REGISTER)),
                word("a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"),
                word("0c")
            )
        );

        let claim = claim_call(
            &asset,
            "ethereum:0x1111111111111111111111111111111111111111",
        )
        .unwrap();
        let VaultCall::Ethereum {
            to,
            signature,
            calldata,
            ..
        } = &claim
        else {
            panic!()
        };
        assert_eq!(to, ERC20_VAULT);
        assert_eq!(signature, "claim(address,uint8,address)");
        assert_eq!(
            calldata,
            &format!(
                "0x{}{}{}{}",
                hex::encode(selector(VAULT_CLAIM)),
                word("a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"),
                word("0c"),
                word("1111111111111111111111111111111111111111")
            )
        );
        // The selectors differ from one another.
        assert_ne!(selector(VAULT_DEPOSIT), selector(VAULT_CLAIM));
    }

    #[test]
    fn fa2_vault_calls_are_michelson() {
        let asset = TokenAsset::parse_ref(&format!("{FA2};k=3")).unwrap();
        let pkh = [0x01; 32];
        assert!(
            deposit_calls(&asset, "5000", &pkh, None).is_err(),
            "an FA2 deposit names the owner"
        );
        let owner = "tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx";
        let calls = deposit_calls(&asset, "5000", &pkh, Some(owner)).unwrap();
        let expect = [
            (
                "KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi",
                "update_operators",
                format!("{{ Left (Pair \"{owner}\" (Pair \"{FA2_VAULT}\" 7)) }}"),
            ),
            (
                FA2_VAULT,
                "deposit",
                format!(
                    "Pair \"KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi\" (Pair 7 (Pair 3 (Pair 5000 0x{})))",
                    "01".repeat(32)
                ),
            ),
            (
                "KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi",
                "update_operators",
                format!("{{ Right (Pair \"{owner}\" (Pair \"{FA2_VAULT}\" 7)) }}"),
            ),
        ];
        assert_eq!(calls.len(), expect.len());
        for (call, (want_to, want_ep, want_arg)) in calls.iter().zip(expect.iter()) {
            let VaultCall::Tezos {
                to,
                entrypoint,
                arg,
                ..
            } = call
            else {
                panic!("an FA2 deposit is Michelson calls")
            };
            assert_eq!(to, want_to);
            assert_eq!(entrypoint, want_ep);
            assert_eq!(arg, want_arg);
        }
        assert_eq!(
            calls[1].command("http://n", Some("alice")),
            format!(
                "octez-client transfer 0 from alice to {FA2_VAULT} --entrypoint deposit --arg '{}' \
                 --burn-cap 1 --storage-limit 2000",
                expect[1].2
            )
        );
        // Only the vault's calls set the storage limit by hand: the token's
        // own `update_operators` is estimated as usual.
        assert!(!calls[0]
            .command("http://n", Some("alice"))
            .contains("--storage-limit"));
        let register = register_calls(&asset).unwrap();
        let VaultCall::Tezos {
            entrypoint, arg, ..
        } = &register[0]
        else {
            panic!()
        };
        assert_eq!(entrypoint, "register");
        assert_eq!(
            arg,
            "Pair \"KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi\" (Pair 7 3)"
        );
        let claim = claim_call(&asset, &format!("tezos:{owner}")).unwrap();
        let VaultCall::Tezos {
            to,
            entrypoint,
            arg,
            ..
        } = &claim
        else {
            panic!()
        };
        assert_eq!(to, FA2_VAULT);
        assert_eq!(entrypoint, "claim");
        assert_eq!(
            arg,
            &format!("Pair \"KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi\" (Pair 7 (Pair 3 \"{owner}\"))")
        );
        // Every vault call sets the storage limit: register, deposit, claim,
        // claim_to.
        let bob = "KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi";
        let claim_to = claim_to_call(&asset, &format!("tezos:{owner}"), bob).unwrap();
        for call in [&register[0], &calls[1], &claim, &claim_to] {
            let cmd = call.command("http://n", Some("alice"));
            assert!(cmd.ends_with(" --burn-cap 1 --storage-limit 2000"), "{cmd}");
            let v = serde_json::to_value(call).unwrap();
            assert_eq!(v["storage_limit"], VAULT_STORAGE_LIMIT, "{v}");
        }
        // `%claim_to (token, token_id, k, to)`: the fa2_vault.tz parameter
        // `pair %claim_to (address %token) (pair (nat %token_id) (pair (nat
        // %k) (address %to)))`.
        let VaultCall::Tezos {
            to,
            entrypoint,
            arg,
            ..
        } = &claim_to
        else {
            panic!()
        };
        assert_eq!(to, FA2_VAULT);
        assert_eq!(entrypoint, "claim_to");
        assert_eq!(
            arg,
            &format!("Pair \"KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi\" (Pair 7 (Pair 3 \"{bob}\"))")
        );
        assert!(claim_to_call(&asset, &format!("tezos:{owner}"), "0x11").is_err());
        assert!(claim_to_call(&asset, &format!("tezos:{owner}"), "tz1nope").is_err());
        assert!(
            claim_to_call(
                &asset,
                "ethereum:0x1111111111111111111111111111111111111111",
                bob
            )
            .is_err(),
            "the claim's recipient is of the home runtime"
        );
    }

    /// The selector of `claimTo(address,uint8,address)`, computed apart
    /// from the wallet (a standalone Keccak-256).
    const CLAIM_TO_SELECTOR: &str = "8549b7f0";

    /// `claimTo(address token, uint8 k, address to)` of
    /// tzel_erc20_vault.sol: its selector is the Keccak-256 of the
    /// signature, and its three arguments are static words.
    #[test]
    fn erc20_claim_to_is_abi_encoded() {
        assert_eq!(VAULT_CLAIM_TO, "claimTo(address,uint8,address)");
        assert_eq!(hex::encode(selector(VAULT_CLAIM_TO)), CLAIM_TO_SELECTOR);
        assert_ne!(selector(VAULT_CLAIM_TO), selector(VAULT_CLAIM));
        let asset = TokenAsset::parse_ref(&format!("{USDC};k=12")).unwrap();
        let alice = "ethereum:0x1111111111111111111111111111111111111111";
        let call =
            claim_to_call(&asset, alice, "0x2222222222222222222222222222222222222222").unwrap();
        let VaultCall::Ethereum {
            to,
            signature,
            args,
            calldata,
            ..
        } = &call
        else {
            panic!()
        };
        assert_eq!(to, ERC20_VAULT);
        assert_eq!(signature, VAULT_CLAIM_TO);
        assert_eq!(
            args,
            &[
                "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
                "12",
                "0x2222222222222222222222222222222222222222"
            ]
        );
        assert_eq!(
            calldata,
            &format!(
                "0x{}{}{}{}",
                CLAIM_TO_SELECTOR,
                word("a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"),
                word("0c"),
                word("2222222222222222222222222222222222222222")
            )
        );
        // Mixed case is accepted and lowered; the vault itself is refused.
        assert!(claim_to_call(&asset, alice, "0x2222222222222222222222222222222222222AbC").is_ok());
        assert!(claim_to_call(&asset, alice, ERC20_VAULT).is_err());
        assert!(claim_to_call(&asset, alice, "0x22").is_err());
        assert!(claim_to_call(&asset, alice, "tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx").is_err());
        // The command is a `cast send` to the vault, from the user's key.
        let cmd = call.command("http://n", None);
        assert!(
            cmd.starts_with(&format!(
                "cast send --rpc-url http://n {ERC20_VAULT} 'claimTo(address,uint8,address)' "
            )),
            "{cmd}"
        );
    }

    /// Values printed in shell commands come out as one word each, whatever
    /// they hold.
    #[test]
    fn printed_commands_quote_every_value() {
        assert_eq!(sh_quote("alice"), "alice");
        assert_eq!(
            sh_quote("https://node.example:8545/x"),
            "https://node.example:8545/x"
        );
        assert_eq!(sh_quote(""), "''");
        let hostile = "a'b; echo $(id) `id` \"q\" \\ \n|&<>*?";
        let quoted = sh_quote(hostile);
        assert!(
            quoted.starts_with('\'') && quoted.ends_with('\''),
            "{quoted}"
        );
        assert!(quoted.contains("'\\''"), "{quoted}");
        // The shell reads the quoted word back as the value, unexpanded.
        #[cfg(unix)]
        {
            let out = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(format!("printf %s {}", quoted))
                .output()
                .unwrap();
            assert_eq!(String::from_utf8(out.stdout).unwrap(), hostile);
        }
        let asset = TokenAsset::parse_ref(&format!("{USDC};k=0")).unwrap();
        let call = &register_calls(&asset).unwrap()[0];
        let cmd = call.command("http://n/$(id)", None);
        assert!(
            cmd.starts_with("cast send --rpc-url 'http://n/$(id)' "),
            "{cmd}"
        );
        let fa2 = TokenAsset::parse_ref(&format!("{FA2};k=0")).unwrap();
        let call = &register_calls(&fa2).unwrap()[0];
        let cmd = call.command("http://n", Some("x;id"));
        assert!(
            cmd.starts_with("octez-client transfer 0 from 'x;id' to "),
            "{cmd}"
        );
    }

    /// The FA2 deposit as one `multiple transfers` operation: the same
    /// three calls, in order.
    #[test]
    fn fa2_deposits_batch_into_one_operation() {
        let asset = TokenAsset::parse_ref(&format!("{FA2};k=3")).unwrap();
        let owner = "tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx";
        let calls = deposit_calls(&asset, "5000", &[0x01; 32], Some(owner)).unwrap();
        let cmd = batch_command(&calls, Some(owner));
        let prefix = format!("octez-client multiple transfers from {owner} using '");
        let json = cmd
            .strip_prefix(&prefix)
            .and_then(|rest| rest.strip_suffix("' --burn-cap 1"))
            .unwrap_or_else(|| panic!("{cmd}"));
        let v: serde_json::Value = serde_json::from_str(json).unwrap();
        let transfers = v.as_array().unwrap();
        assert_eq!(transfers.len(), 3);
        for (t, call) in transfers.iter().zip(&calls) {
            let VaultCall::Tezos {
                to,
                entrypoint,
                arg,
                ..
            } = call
            else {
                panic!()
            };
            assert_eq!(t["destination"], *to);
            assert_eq!(t["amount"], "0");
            assert_eq!(t["entrypoint"], *entrypoint);
            assert_eq!(t["arg"], *arg);
        }
        // The vault's deposit sets its storage limit, as `octez-client`
        // reads it (a string); the token's `update_operators` do not.
        assert_eq!(transfers[1]["storage-limit"], "2000");
        assert!(transfers[0].get("storage-limit").is_none());
        assert!(transfers[2].get("storage-limit").is_none());
    }

    #[test]
    fn registry_records_decode_and_must_match_their_id() {
        let asset = TokenAsset::parse_ref(&format!("{FA2};k=3")).unwrap();
        let id = asset.asset_id();
        let rec = encode_asset_record(&asset);
        assert_eq!(decode_asset_record(&id, &rec).unwrap(), asset);
        let erc20 = TokenAsset::parse_ref(&format!("{USDC};k=12")).unwrap();
        assert_eq!(
            decode_asset_record(&erc20.asset_id(), &encode_asset_record(&erc20)).unwrap(),
            erc20
        );
        // Stored under another id.
        assert!(decode_asset_record(&erc20.asset_id(), &rec).is_err());
        // Home tag that does not match the token.
        let mut s = rlp::RlpStream::new_list(3);
        s.append(&1u8);
        s.append(&asset.token.canonical().into_bytes());
        s.append(&3u8);
        assert!(decode_asset_record(&id, &s.out()).is_err());
        // Not a 3-item list.
        let mut s = rlp::RlpStream::new_list(2);
        s.append(&0u8);
        s.append(&asset.token.canonical().into_bytes());
        assert!(decode_asset_record(&id, &s.out()).is_err());
        assert!(decode_asset_record(&id, b"").is_err());
    }
}
