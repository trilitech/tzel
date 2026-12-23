//! The wallet's token commands: tracking token assets, deposits into the
//! zone's vaults, and claims (`specs/tezosx-detailed.md` §6–7). Shield,
//! transfer and unshield of a token are the tez commands with `--asset`.

use super::*;
use crate::token::{self, Home, TokenAsset, TokenRef, VaultCall};

/// An amount of a token, as the user gave it.
pub(super) enum TokenAmount {
    /// Base units (the token's smallest unit), decimal.
    Base(String),
    /// Tokens, with a decimal point; needs the token's decimals.
    Tokens(String),
}

/// Whether `value` reads as a hex asset_id (as `parse_asset_id_hex` takes
/// it). Token names may not look like one.
fn looks_like_hex_id(value: &str) -> bool {
    let body = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    !body.is_empty() && body.len() <= 64 && body.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A tracked token, by name, by `asset_ref` or by asset_id.
fn find_tracked<'a>(w: &'a WalletFile, value: &str) -> Option<(TokenAsset, &'a TrackedToken)> {
    let by_ref = TokenAsset::parse_ref(value).ok();
    let by_id = if looks_like_hex_id(value) {
        parse_asset_id_hex(value).ok()
    } else {
        None
    };
    w.tokens.iter().find_map(|t| {
        let asset = t.asset().ok()?;
        let hit = t.name.as_deref() == Some(value)
            || by_ref.as_ref() == Some(&asset)
            || by_id == Some(asset.asset_id());
        hit.then_some((asset, t))
    })
}

/// The asset_id of an `--asset` argument: absent, `tez` (or empty, `0`), a name
/// given to `token add`, an `asset_ref` (`<token>;k=<k>`), or a hex asset_id.
pub(super) fn resolve_asset_arg(wallet_path: &str, value: Option<&str>) -> Result<F, String> {
    let Some(value) = value else {
        return Ok(ASSET_TEZ);
    };
    let value = value.trim();
    if value.is_empty() || value.eq_ignore_ascii_case("tez") || value == "0" {
        return Ok(ASSET_TEZ);
    }
    if value.contains(";k=") {
        return Ok(TokenAsset::parse_ref(value)?.asset_id());
    }
    if looks_like_hex_id(value) {
        return parse_asset_id_hex(value);
    }
    let w = load_wallet(wallet_path)?;
    resolve_asset_in(&w, value)
}

fn resolve_asset_in(w: &WalletFile, value: &str) -> Result<F, String> {
    find_tracked(w, value)
        .map(|(asset, _)| asset.asset_id())
        .ok_or_else(|| unknown_token(value))
}

fn unknown_token(value: &str) -> String {
    if TokenRef::parse(value).is_ok() {
        format!(
            "{:?} names a token but not its exponent: pass `{};k=<k>` or a name given to \
             `tzel-wallet token add`",
            value, value
        )
    } else {
        format!(
            "unknown asset {:?}: pass `tez`, a name given to `tzel-wallet token add`, \
             `<token>;k=<k>`, or a hex asset_id",
            value
        )
    }
}

/// A token asset from a command argument, and what the wallet tracks of it:
/// an `asset_ref`, a tracked name, or a hex asset_id that is tracked or that
/// the zone has registered.
fn token_asset_of(
    w: &WalletFile,
    value: &str,
    zone: Option<(&impl zone::ZoneState, u64)>,
) -> Result<(TokenAsset, Option<TrackedToken>), String> {
    let value = value.trim();
    if let Some((asset, t)) = find_tracked(w, value) {
        return Ok((asset, Some(t.clone())));
    }
    if value.contains(";k=") {
        return Ok((TokenAsset::parse_ref(value)?, None));
    }
    if looks_like_hex_id(value) {
        let id = parse_asset_id_hex(value)?;
        if id == ASSET_TEZ {
            return Err("tez is not a token: use `deposit`, and tez unshields pay directly".into());
        }
        if let Some((zone, block)) = zone {
            if let Some(asset) = zone.asset(block, &id)? {
                return Ok((asset, None));
            }
        }
        return Err(format!(
            "asset {} is neither tracked by this wallet nor registered in the zone",
            hex::encode(id)
        ));
    }
    Err(unknown_token(value))
}

/// How the wallet names an asset: `tez`, a tracked token's name or
/// `asset_ref`, or the hex asset_id.
pub(super) fn asset_label(w: &WalletFile, asset_id: &F) -> String {
    if *asset_id == ASSET_TEZ {
        return "tez".into();
    }
    w.tokens
        .iter()
        .find(|t| t.asset().is_ok_and(|a| a.asset_id() == *asset_id))
        .map(|t| t.name.clone().unwrap_or_else(|| t.asset_ref.clone()))
        .unwrap_or_else(|| hex::encode(asset_id))
}

/// `units` of an asset in words: for a tracked token, also in base units
/// (and in tokens when its decimals are known).
pub(super) fn describe_units(w: &WalletFile, asset_id: &F, units: u128) -> String {
    if *asset_id == ASSET_TEZ {
        return format!("{} mutez", units);
    }
    let Some(t) = w
        .tokens
        .iter()
        .find(|t| t.asset().is_ok_and(|a| a.asset_id() == *asset_id))
    else {
        return format!("{} units", units);
    };
    let Ok(asset) = t.asset() else {
        return format!("{} units", units);
    };
    let base = token::units_to_base(units, asset.k);
    match t.decimals {
        Some(d) => format!(
            "{} units = {} tokens ({} base units)",
            units,
            token::format_base(&base, d),
            base
        ),
        None => format!("{} units = {} base units", units, base),
    }
}

fn call_json(call: &VaultCall, rpc_url: &str, source: Option<&str>) -> serde_json::Value {
    let mut v = serde_json::to_value(call).unwrap_or(serde_json::Value::Null);
    if let Some(map) = v.as_object_mut() {
        map.insert(
            "command".into(),
            serde_json::Value::String(call.command(rpc_url, source)),
        );
    }
    v
}

fn print_calls(calls: &[VaultCall], rpc_url: &str, source: Option<&str>) {
    for (i, call) in calls.iter().enumerate() {
        println!("  {}. {}:", i + 1, call.what());
        println!("     {}", call.command(rpc_url, source));
    }
}

/// The account an FA2 deposit's tokens come from: an implicit account,
/// which `update_operators` names as the owner.
fn fa2_owner(source: Option<&str>) -> Result<String, String> {
    let source = source
        .ok_or("an FA2 deposit needs --source, the tz1/tz2/tz3 account the tokens come from")?
        .trim();
    match tzel_services::l1_address::parse_l1_contract(source) {
        Some((tzel_services::l1_address::L1Contract::Implicit, canonical))
            if canonical == source =>
        {
            Ok(canonical)
        }
        _ => Err(format!(
            "--source must be a tz1/tz2/tz3 address (it is the tokens' owner): {:?}",
            source
        )),
    }
}

// ═══════════════════════════════════════════════════════════════════════
// token add / list / register
// ═══════════════════════════════════════════════════════════════════════

pub(super) fn run_user_token(wallet_path: &str, cmd: UserTokenCmd) -> Result<(), String> {
    match cmd {
        UserTokenCmd::Add {
            token,
            k,
            decimals,
            name,
        } => cmd_token_add(wallet_path, &token, k, decimals, name),
        UserTokenCmd::List => cmd_token_list(wallet_path),
        UserTokenCmd::Register { token, source } => {
            check_source(source.as_deref())?;
            let profile = load_required_network_profile(wallet_path)?;
            cmd_token_register(wallet_path, &profile, &token, source.as_deref())
        }
    }
}

/// A token name must not read as another form of `--asset`, and is printed
/// in shell commands: letters, digits, `.`, `_` and `-` only, with at least
/// one character that is not a hex digit.
fn check_token_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.eq_ignore_ascii_case("tez")
        || looks_like_hex_id(name)
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        || name.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(format!(
            "token name {:?} is reserved or ambiguous: use letters, digits, `.`, `_` and `-`, \
             not only hex digits, and not `tez`",
            name
        ));
    }
    Ok(())
}

/// A `--source`: an `octez-client` alias (letters, digits, `.`, `_`, `-`)
/// or a Tezos address. It is printed in shell commands.
fn check_source(source: Option<&str>) -> Result<(), String> {
    let Some(source) = source else {
        return Ok(());
    };
    let is_alias = !source.is_empty()
        && !source.starts_with('-')
        && source
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    let is_address = tzel_services::l1_address::parse_l1_contract(source)
        .is_some_and(|(_, canonical)| canonical == source);
    if is_alias || is_address {
        Ok(())
    } else {
        Err(format!(
            "--source must be an octez-client alias (letters, digits, `.`, `_`, `-`) or a Tezos \
             address: {:?}",
            source
        ))
    }
}

/// The exponent of a new tracked token: `--k`, else the recommendation for
/// `--decimals`.
fn choose_k(k: Option<u8>, decimals: Option<u8>) -> Result<u8, String> {
    k.or(decimals.map(token::recommend_k)).ok_or_else(|| {
        "pass --k, or the token's --decimals for the recommended k = max(0, decimals - 6)".into()
    })
}

/// Track `asset` under `name` and `decimals` (updating a tracked one).
fn track_token(
    w: &mut WalletFile,
    asset: &TokenAsset,
    name: Option<String>,
    decimals: Option<u8>,
) -> Result<(), String> {
    let asset_ref = asset.asset_ref();
    if let Some(name) = &name {
        check_token_name(name)?;
        if let Some(other) = w
            .tokens
            .iter()
            .find(|t| t.name.as_deref() == Some(name) && t.asset_ref != asset_ref)
        {
            return Err(format!(
                "the name {:?} is already used by {}",
                name, other.asset_ref
            ));
        }
    }
    match w.tokens.iter_mut().find(|t| t.asset_ref == asset_ref) {
        Some(t) => {
            if name.is_some() {
                t.name = name;
            }
            if decimals.is_some() {
                t.decimals = decimals;
            }
        }
        None => w.tokens.push(TrackedToken {
            asset_ref,
            name,
            decimals,
        }),
    }
    Ok(())
}

fn cmd_token_add(
    path: &str,
    token: &str,
    k: Option<u8>,
    decimals: Option<u8>,
    name: Option<String>,
) -> Result<(), String> {
    let token = TokenRef::parse(token)?;
    let recommended = decimals.map(token::recommend_k);
    let asset = TokenAsset::new(token, choose_k(k, decimals)?)?;
    let mut w = load_wallet(path)?;
    track_token(&mut w, &asset, name.clone(), decimals)?;
    save_wallet(path, &w)?;

    let asset_id = asset.asset_id();
    user_out!(
        json: {
            "asset_ref" => asset.asset_ref(),
            "asset_id" => hex::encode(asset_id),
            "home" => asset.home(),
            "k" => asset.k,
            "recommended_k" => recommended,
            "decimals" => decimals,
            "name" => &name,
        },
        human: "Tracking {} (asset_id {}): units of 10^{} base units",
        asset.asset_ref(), hex::encode(asset_id), asset.k
    );
    if let Some(r) = recommended.filter(|r| *r != asset.k) {
        eprintln!(
            "Note: the recommended k for {} decimals is {}. A different k is a different asset \
             (its own pools, notes and claims): use the k other holders of this token use.",
            decimals.unwrap_or_default(),
            r
        );
    }
    // Other exponents of the same token the zone already has: a different
    // k does not mix with them.
    let profile_path = default_network_profile_path(path);
    if profile_path.exists() {
        let others = load_network_profile(&profile_path).and_then(|profile| {
            profile.validate()?;
            profile.check_transport(insecure_http_override())?;
            let zone = zone::zone_state(&profile);
            let block = zone.head()?;
            registered_assets(&zone, block)
        });
        match others {
            Ok(registered) => {
                for other in registered
                    .iter()
                    .filter(|a| a.token == asset.token && a.k != asset.k)
                {
                    eprintln!(
                        "Note: the zone already has this token with k = {} ({}).",
                        other.k,
                        other.asset_ref()
                    );
                }
            }
            Err(e) => eprintln!("(could not read the zone's registered assets: {})", e),
        }
    }
    Ok(())
}

/// The token assets the zone has registered. A record that does not decode
/// is skipped with a warning.
fn registered_assets(zone: &impl zone::ZoneState, block: u64) -> Result<Vec<TokenAsset>, String> {
    let mut out = Vec::new();
    for id in zone.assets(block)? {
        match zone.asset(block, &id) {
            Ok(Some(asset)) => out.push(asset),
            Ok(None) => {}
            Err(e) => eprintln!("warning: skipping asset {}: {}", hex::encode(id), e),
        }
    }
    Ok(out)
}

fn cmd_token_list(path: &str) -> Result<(), String> {
    let w = load_wallet(path)?;
    let profile_path = default_network_profile_path(path);
    let registered = if profile_path.exists() {
        let profile = load_network_profile(&profile_path)?;
        profile.validate()?;
        profile.check_transport(insecure_http_override())?;
        let zone = zone::zone_state(&profile);
        let block = zone.head()?;
        Some(registered_assets(&zone, block)?)
    } else {
        None
    };
    let mut rows: Vec<serde_json::Value> = Vec::new();
    let mut seen: Vec<F> = Vec::new();
    for t in &w.tokens {
        let asset = t.asset()?;
        let id = asset.asset_id();
        seen.push(id);
        let is_registered = registered
            .as_ref()
            .map(|r| r.iter().any(|a| a.asset_id() == id));
        rows.push(serde_json::json!({
            "asset_ref": asset.asset_ref(),
            "asset_id": hex::encode(id),
            "home": asset.home(),
            "k": asset.k,
            "name": t.name,
            "decimals": t.decimals,
            "tracked": true,
            "registered": is_registered,
        }));
    }
    for asset in registered.iter().flatten() {
        let id = asset.asset_id();
        if seen.contains(&id) {
            continue;
        }
        rows.push(serde_json::json!({
            "asset_ref": asset.asset_ref(),
            "asset_id": hex::encode(id),
            "home": asset.home(),
            "k": asset.k,
            "tracked": false,
            "registered": true,
        }));
    }
    if json_mode() {
        user_json_put("tokens", serde_json::Value::Array(rows));
        return Ok(());
    }
    if rows.is_empty() {
        println!("No token assets (add one with `tzel-wallet token add`).");
    }
    for r in &rows {
        let name = r["name"]
            .as_str()
            .map(|n| format!("{n}: "))
            .unwrap_or_default();
        let state = match (r["tracked"].as_bool(), r["registered"].as_bool()) {
            (Some(true), Some(true)) => "tracked, registered",
            (Some(true), Some(false)) => "tracked, not registered yet",
            (Some(true), None) => "tracked",
            _ => "registered",
        };
        println!(
            "{}{} [{}]\n  asset_id {}",
            name,
            r["asset_ref"].as_str().unwrap_or_default(),
            state,
            r["asset_id"].as_str().unwrap_or_default()
        );
    }
    Ok(())
}

fn cmd_token_register(
    path: &str,
    profile: &ZoneProfile,
    token_arg: &str,
    source: Option<&str>,
) -> Result<(), String> {
    let w = load_wallet(path)?;
    let (asset, _) = token_asset_of(
        &w,
        token_arg,
        None::<(&zone::DurableZone<zone::EvmNode>, u64)>,
    )?;
    let calls = token::register_calls(&asset)?;
    let json: Vec<_> = calls
        .iter()
        .map(|c| call_json(c, &profile.rpc_url, source))
        .collect();
    user_out!(
        json: {
            "asset_ref" => asset.asset_ref(),
            "asset_id" => hex::encode(asset.asset_id()),
            "calls" => json,
        },
        human: "Register {} (asset_id {}) with this call:",
        asset.asset_ref(), hex::encode(asset.asset_id())
    );
    if !json_mode() {
        print_calls(&calls, &profile.rpc_url, source);
    }
    Ok(())
}

// ═══════════════════════════════════════════════════════════════════════
// Deposits
// ═══════════════════════════════════════════════════════════════════════

/// `deposit --pubkey-hash`: more tez into a pool this wallet already has,
/// e.g. the tez that pays the fees of a token pool's shield.
pub(super) fn cmd_deposit_top_up(
    path: &str,
    profile: &ZoneProfile,
    pubkey_hash_arg: &str,
    amount: u64,
) -> Result<(), String> {
    if amount == 0 {
        return Err("deposit amount must be greater than zero".into());
    }
    let pubkey_hash = parse_pubkey_hash_hex(pubkey_hash_arg)?;
    let mut wallet = load_wallet(path)?;
    let pool = wallet
        .pending_deposits
        .iter()
        .find(|p| p.pubkey_hash == pubkey_hash)
        .cloned()
        .ok_or_else(|| {
            format!(
                "pool {} is not one of this wallet's: only its own pools can be shielded",
                pubkey_hash_arg
            )
        })?;
    match wallet
        .pending_deposits
        .iter_mut()
        .find(|p| p.asset_id == ASSET_TEZ && p.pubkey_hash == pubkey_hash)
    {
        Some(p) => p.amount = p.amount.saturating_add(amount),
        None => wallet.pending_deposits.push(PendingDeposit {
            asset_id: ASSET_TEZ,
            amount,
            operation_hash: None,
            shielded_cm: None,
            ..pool
        }),
    }
    save_wallet(path, &wallet)?;
    let call = zone::deposit_call(&pubkey_hash, amount);
    let cast = call.cast_command(&profile.rpc_url);
    user_out!(
        json: {
            "to" => &call.to,
            "signature" => &call.signature,
            "args" => &call.args,
            "value_wei" => &call.value_wei,
            "cast_command" => &cast,
            "pubkey_hash" => pubkey_hash_hex(&pubkey_hash),
            "asset_id" => hex::encode(ASSET_TEZ),
            "amount" => amount,
            "pending_saved" => true,
        },
        human: "Prepared a top-up of {} mutez into pool {} (not sent)",
        amount, pubkey_hash_hex(&pubkey_hash)
    );
    if !json_mode() {
        println!("Send this EVM transaction from a funded account of the zone:");
        println!("  {}", cast);
    }
    Ok(())
}

pub(super) fn cmd_deposit_token(
    path: &str,
    profile: &ZoneProfile,
    token_arg: &str,
    amount: TokenAmount,
    fee_deposit: Option<u64>,
    source: Option<&str>,
) -> Result<(), String> {
    check_source(source)?;
    let zone = zone::zone_state(profile);
    let block = zone.head()?;
    let auth_domain = checked_auth_domain(path, profile, &zone, block)?;
    let mut wallet = load_wallet(path)?;
    let (asset, tracked) = token_asset_of(&wallet, token_arg, Some((&zone, block)))?;
    let decimals = tracked.as_ref().and_then(|t| t.decimals);
    let base = match amount {
        TokenAmount::Base(a) => token::canonical_nat(a.trim())?,
        TokenAmount::Tokens(t) => {
            let decimals = decimals.ok_or_else(|| {
                "--tokens needs the token's decimals: `tzel-wallet token add ... --decimals <d>`, \
                 or pass --amount in base units"
                    .to_string()
            })?;
            token::token_amount_to_base(&t, decimals)?
        }
    };
    // What the vault will credit and refund: refused here if it is below
    // one unit or above 2^64 - 1 units.
    let split = token::split_deposit(&base, asset.k)?;
    let owner = match asset.home() {
        Home::Tezos => Some(fa2_owner(source)?),
        Home::Ethereum => None,
    };
    if let Some(registered) = zone.asset(block, &asset.asset_id())? {
        if registered != asset {
            return Err(format!(
                "the zone's record of {} differs: {}",
                hex::encode(asset.asset_id()),
                registered.asset_ref()
            ));
        }
    }
    let fee_deposit = match fee_deposit {
        Some(f) => f,
        None => {
            // An estimate: the shield's fee is quoted again when it is made.
            // Capped by the profile's max_fee_mutez like any fee: above it,
            // only an explicit --fee-deposit.
            zone_tx_fee(&zone, profile, FeeChoice::default())
                .map_err(|e| {
                    format!(
                        "{}. For this deposit, pass the tez for the shield's fees explicitly \
                         with --fee-deposit <mutez>",
                        e
                    )
                })?
                .fee
                .checked_add(profile.producer_fee)
                .ok_or("fee overflow")?
        }
    };

    let (pubkey_hash, blind, address_index) = new_deposit_pool(path, &mut wallet, &auth_domain)?;
    let calls = token::deposit_calls(&asset, &base, &pubkey_hash, owner.as_deref())?;
    // Persist the pools before anyone sends a deposit: only the wallet that
    // knows the blind can shield them.
    let asset_id = asset.asset_id();
    wallet.pending_deposits.push(PendingDeposit {
        asset_id,
        pubkey_hash,
        blind,
        address_index,
        auth_domain,
        amount: split.units,
        operation_hash: None,
        shielded_cm: None,
    });
    if fee_deposit > 0 {
        wallet.pending_deposits.push(PendingDeposit {
            asset_id: ASSET_TEZ,
            pubkey_hash,
            blind,
            address_index,
            auth_domain,
            amount: fee_deposit,
            operation_hash: None,
            shielded_cm: None,
        });
    }
    if tracked.is_none() {
        track_token(&mut wallet, &asset, None, None)?;
    }
    save_wallet(path, &wallet)?;

    let tez_call = (fee_deposit > 0).then(|| zone::deposit_call(&pubkey_hash, fee_deposit));
    let tez_cast = tez_call.as_ref().map(|c| c.cast_command(&profile.rpc_url));
    let calls_json: Vec<_> = calls
        .iter()
        .map(|c| call_json(c, &profile.rpc_url, owner.as_deref()))
        .collect();
    let pkh_hex = pubkey_hash_hex(&pubkey_hash);
    let asset_name = asset_label(&wallet, &asset_id);
    let in_tokens = decimals.map(|d| {
        format!(
            "= {} tokens at {} decimals (k={})",
            token::format_base(&base, d),
            d,
            asset.k
        )
    });
    let batch =
        (asset.home() == Home::Tezos).then(|| token::batch_command(&calls, owner.as_deref()));
    user_out!(
        json: {
            "asset_ref" => asset.asset_ref(),
            "asset_id" => hex::encode(asset_id),
            "pubkey_hash" => &pkh_hex,
            "amount_base" => &base,
            "decimals" => decimals,
            "units" => split.units,
            "refund_base" => &split.refund,
            "calls" => calls_json,
            "batch_command" => &batch,
            "fee_deposit_mutez" => fee_deposit,
            "fee_deposit_cast_command" => &tez_cast,
            "pending_saved" => true,
        },
        human: "Prepared a deposit of {} base units of {} into pool {} (not sent): the vault \
                credits {} units and refunds {} base units",
        base, asset_name, pkh_hex, split.units, split.refund
    );
    if !json_mode() {
        match &in_tokens {
            Some(t) => println!("  {} base units {}", base, t),
            None => println!(
                "  {} base units (k={}; the wallet does not know the token's decimals)",
                base, asset.k
            ),
        }
        match asset.home() {
            Home::Ethereum => {
                println!(
                    "Send these EVM transactions, in order, from the account holding the tokens:"
                );
                print_calls(&calls, &profile.rpc_url, owner.as_deref());
                println!(
                    "Note: some tokens (USDT among them) refuse to change a non-zero allowance: \
                     if the vault still has one, send approve(vault, 0) first."
                );
            }
            Home::Tezos => {
                println!(
                    "Send these Michelson operations, in order, from {} (add `-E <endpoint>` for \
                     the zone's Michelson runtime):",
                    owner.as_deref().unwrap_or_default()
                );
                print_calls(&calls, &profile.rpc_url, owner.as_deref());
                if let Some(batch) = &batch {
                    println!(
                        "Or as one operation, all three applied or none (the vault is never left \
                         an operator):"
                    );
                    println!("     {}", batch);
                }
            }
        }
        match &tez_cast {
            Some(cast) => {
                println!(
                    "The shield's fees are paid in tez from the same pool: deposit {} mutez ({} \
                     tez) with this EVM transaction:",
                    fee_deposit,
                    mutez_to_tez_string(fee_deposit)
                );
                println!("  {}", cast);
                println!(
                    "Privacy: the gateway call is public and names the same pool as the token \
                     deposit, so the account that sends it is publicly linked to the token's \
                     depositor. Send it from that same account, or from one you do not mind \
                     linking to it."
                );
            }
            None => println!(
                "No tez deposited for the shield's fees: top the pool up with `tzel-wallet \
                 deposit --pubkey-hash {} --amount <mutez>` before shielding (the account that \
                 sends it is publicly linked to the token's depositor).",
                pkh_hex
            ),
        }
        println!(
            "Then run `tzel-wallet shield --pubkey-hash {} --asset {}` once they are applied.",
            pkh_hex,
            tracked
                .as_ref()
                .and_then(|t| t.name.clone())
                .unwrap_or_else(|| token::sh_quote(&asset.asset_ref()))
        );
    }
    Ok(())
}

// ═══════════════════════════════════════════════════════════════════════
// Claims
// ═══════════════════════════════════════════════════════════════════════

/// A claim the zone holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PendingClaim {
    pub asset_id: F,
    pub recipient: String,
    pub units: u128,
}

/// The non-zero claims among `(asset, recipient)` pairs, in order.
pub(super) fn pending_claims(
    zone: &impl zone::ZoneState,
    block: u64,
    pairs: &[(F, String)],
) -> Result<Vec<PendingClaim>, String> {
    let mut out = Vec::new();
    for (asset_id, recipient) in pairs {
        let units = zone.claim(block, asset_id, recipient)?;
        if units > 0 {
            out.push(PendingClaim {
                asset_id: *asset_id,
                recipient: recipient.clone(),
                units,
            });
        }
    }
    Ok(out)
}

/// The `(asset, recipient)` pairs to look claims up for: those of the
/// wallet's token unshields, and each `extra` recipient with every known
/// token asset (tracked or registered) of its runtime.
fn claim_pairs(
    w: &WalletFile,
    known: &[TokenAsset],
    extra: &[String],
) -> Result<Vec<(F, String)>, String> {
    let mut pairs: Vec<(F, String)> = w
        .claim_recipients
        .iter()
        .map(|c| (c.asset_id, c.recipient.clone()))
        .collect();
    for r in extra {
        let r = zone::zone_recipient(r)?;
        for asset in known {
            let pair = (asset.asset_id(), r.clone());
            if r.starts_with(asset.home().recipient_prefix()) && !pairs.contains(&pair) {
                pairs.push(pair);
            }
        }
    }
    Ok(pairs)
}

pub(super) fn cmd_claims(
    path: &str,
    profile: &ZoneProfile,
    extra: &[String],
) -> Result<(), String> {
    let w = load_wallet(path)?;
    let zone = zone::zone_state(profile);
    let block = zone.head()?;
    let mut known: Vec<TokenAsset> = w.tokens.iter().filter_map(|t| t.asset().ok()).collect();
    for a in registered_assets(&zone, block)? {
        if !known.contains(&a) {
            known.push(a);
        }
    }
    let pairs = claim_pairs(&w, &known, extra)?;
    let claims = pending_claims(&zone, block, &pairs)?;
    let mut rows = Vec::new();
    for c in &claims {
        let asset = known.iter().find(|a| a.asset_id() == c.asset_id);
        rows.push(serde_json::json!({
            "asset_id": hex::encode(c.asset_id),
            "asset_ref": asset.map(|a| a.asset_ref()),
            "recipient": &c.recipient,
            "units": c.units.to_string(),
            "base_units": asset.map(|a| token::units_to_base(c.units, a.k)),
        }));
    }
    if json_mode() {
        user_json_put("claims", serde_json::Value::Array(rows));
        user_json_put("block", serde_json::json!(block));
        return Ok(());
    }
    if claims.is_empty() {
        println!(
            "No pending claims at block {} ({} recipient/asset pair(s) looked up).",
            block,
            pairs.len()
        );
        return Ok(());
    }
    println!("Pending claims at block {}:", block);
    for c in &claims {
        println!(
            "  {} for {}: {}",
            asset_label(&w, &c.asset_id),
            c.recipient,
            describe_units(&w, &c.asset_id, c.units)
        );
        println!(
            "    tzel-wallet claim --token {} --recipient {}",
            hex::encode(c.asset_id),
            c.recipient
        );
    }
    Ok(())
}

pub(super) fn cmd_claim(
    path: &str,
    profile: &ZoneProfile,
    token_arg: &str,
    recipient: &str,
    to: Option<&str>,
    source: Option<&str>,
) -> Result<(), String> {
    check_source(source)?;
    let w = load_wallet(path)?;
    let zone = zone::zone_state(profile);
    let block = zone.head()?;
    let (asset, _) = token_asset_of(&w, token_arg, Some((&zone, block)))?;
    let asset_id = asset.asset_id();
    let recipient = zone::zone_recipient(recipient)?;
    token::check_home_runtime(&asset, &recipient)?;
    let units = zone.claim(block, &asset_id, &recipient)?;
    if units == 0 {
        return Err(format!(
            "the zone holds no claim of {} for {} at block {} (is the unshield applied yet? \
             `tzel-wallet claims` lists the pending ones)",
            asset.asset_ref(),
            recipient,
            block
        ));
    }
    let base = token::units_to_base(units, asset.k);
    let Some(to) = to else {
        let call = token::claim_call(&asset, &recipient)?;
        user_out!(
            json: {
                "asset_ref" => asset.asset_ref(),
                "asset_id" => hex::encode(asset_id),
                "recipient" => &recipient,
                "units" => units.to_string(),
                "base_units" => &base,
                "call" => call_json(&call, &profile.rpc_url, source),
            },
            human: "The claim of {} for {} pays {} (not sent). Send this call (anyone may):",
            asset.asset_ref(), recipient, describe_units(&w, &asset_id, units)
        );
        if !json_mode() {
            print_calls(std::slice::from_ref(&call), &profile.rpc_url, source);
        }
        return Ok(());
    };
    let call = token::claim_to_call(&asset, &recipient, to)?;
    // The vault pays the claim of the call's sender: the recipient sends it.
    let recipient_address = recipient
        .split_once(':')
        .map_or(recipient.as_str(), |(_, a)| a);
    let source = claim_to_source(&asset, recipient_address, source)?;
    user_out!(
        json: {
            "asset_ref" => asset.asset_ref(),
            "asset_id" => hex::encode(asset_id),
            "recipient" => &recipient,
            "to" => to,
            "units" => units.to_string(),
            "base_units" => &base,
            "call" => call_json(&call, &profile.rpc_url, source.as_deref()),
        },
        human: "The claim of {} for {} pays {} to {} (not sent). Send this call from {}, the \
                recipient (the vault pays the claim of the call's sender):",
        asset.asset_ref(), recipient, describe_units(&w, &asset_id, units), to, recipient_address
    );
    if !json_mode() {
        print_calls(
            std::slice::from_ref(&call),
            &profile.rpc_url,
            source.as_deref(),
        );
    }
    Ok(())
}

/// The `octez-client` source of an FA2 `%claim_to`: the recipient, whose
/// claim the vault pays. A `--source` address must be the recipient; an
/// alias is taken as the user's (it must be the recipient's key). Without
/// `--source`, the recipient's address. `None` for an ERC-20 claim.
fn claim_to_source(
    asset: &TokenAsset,
    recipient_address: &str,
    source: Option<&str>,
) -> Result<Option<String>, String> {
    if asset.home() != Home::Tezos {
        return Ok(source.map(str::to_string));
    }
    match source {
        None => Ok(Some(recipient_address.to_string())),
        Some(s) if tzel_services::l1_address::parse_l1_contract(s).is_some() => {
            if s == recipient_address {
                Ok(Some(s.to_string()))
            } else {
                Err(format!(
                    "--source {s} is not the claim's recipient {recipient_address}: the vault \
                     pays the claim of the call's sender, so only the recipient can redirect it"
                ))
            }
        }
        Some(alias) => Ok(Some(alias.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{spawn_mock_zone, test_wallet, zone_profile_for_url, MockZone};
    use super::*;
    use crate::token::encode_asset_record;

    const ERC20_REF: &str = "ethereum:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48;k=12";
    const FA2_REF: &str = "tezos:KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi#7;k=0";
    const EVM_ALICE: &str = "ethereum:0x1111111111111111111111111111111111111111";
    const TZ_ALICE: &str = "tezos:tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx";

    fn mock_with(assets: &[&TokenAsset], claims: &[(&TokenAsset, &str, u128)]) -> MockZone {
        let mut zone = MockZone::default();
        for a in assets {
            zone.assets.push(a.asset_id());
            zone.extra
                .insert(zone::path::asset(&a.asset_id()), encode_asset_record(a));
        }
        for (a, r, units) in claims {
            zone.extra.insert(
                zone::path::claim(&a.asset_id(), &zone::recipient_id(r)),
                units.to_le_bytes().to_vec(),
            );
        }
        zone
    }

    #[test]
    fn assets_resolve_by_name_ref_and_id() {
        let erc20 = TokenAsset::parse_ref(ERC20_REF).unwrap();
        let mut w = test_wallet(1);
        track_token(&mut w, &erc20, Some("usdc".into()), Some(18)).unwrap();
        let id = erc20.asset_id();
        assert_eq!(resolve_asset_in(&w, "usdc").unwrap(), id);
        assert_eq!(find_tracked(&w, ERC20_REF).unwrap().0, erc20);
        assert_eq!(find_tracked(&w, &hex::encode(id)).unwrap().0, erc20);
        assert!(resolve_asset_in(&w, "dai").is_err());
        let e = resolve_asset_in(&w, "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48x").unwrap_err();
        assert!(e.contains("unknown asset"), "{e}");
        let e = unknown_token("ethereum:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48");
        assert!(e.contains(";k=<k>"), "{e}");
        assert_eq!(asset_label(&w, &id), "usdc");
        assert_eq!(asset_label(&w, &ASSET_TEZ), "tez");
        assert_eq!(
            describe_units(&w, &id, 1_500_000),
            "1500000 units = 1.5 tokens (1500000000000000000 base units)"
        );
        // Names that read as another form of --asset are refused, and a name
        // names one asset.
        for bad in [
            "tez", "Tez", "bad", "0x12", "a:b", "a;k=1", "a b", "", "ab12", "u$d", "u'c", "a`id`",
            "x\ny",
        ] {
            assert!(
                track_token(&mut w, &erc20, Some(bad.into()), None).is_err(),
                "{bad}"
            );
        }
        for good in ["usdc.e", "USD-C", "wrapped_eth2"] {
            assert!(check_token_name(good).is_ok(), "{good}");
        }
        let fa2 = TokenAsset::parse_ref(FA2_REF).unwrap();
        assert!(track_token(&mut w, &fa2, Some("usdc".into()), None).is_err());
        // Re-adding updates in place.
        track_token(&mut w, &erc20, None, Some(6)).unwrap();
        assert_eq!(w.tokens.len(), 1);
        assert_eq!(w.tokens[0].decimals, Some(6));
        assert_eq!(w.tokens[0].name.as_deref(), Some("usdc"));
    }

    #[test]
    fn the_exponent_defaults_to_the_recommendation() {
        assert_eq!(choose_k(None, Some(18)).unwrap(), 12);
        assert_eq!(choose_k(Some(3), Some(18)).unwrap(), 3);
        assert_eq!(choose_k(Some(0), None).unwrap(), 0);
        assert!(choose_k(None, None).is_err());
    }

    #[test]
    fn fa2_owners_are_implicit_accounts() {
        assert_eq!(
            fa2_owner(Some("tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx")).unwrap(),
            "tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx"
        );
        assert!(fa2_owner(None).is_err());
        assert!(fa2_owner(Some("alice")).is_err());
        assert!(fa2_owner(Some("KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi")).is_err());
    }

    #[test]
    fn sources_are_aliases_or_addresses() {
        for ok in [
            None,
            Some("alice"),
            Some("my_key.2-b"),
            Some("tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx"),
            Some("KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi"),
        ] {
            assert!(check_source(ok).is_ok(), "{ok:?}");
        }
        for bad in ["", "-E", "a b", "x;id", "$(id)", "a'b", "tz1 x"] {
            assert!(check_source(Some(bad)).is_err(), "{bad:?}");
        }
    }

    /// Without --fee-deposit, the tez for the shield's fees is the quote,
    /// capped by the profile's max_fee_mutez.
    #[test]
    fn the_default_fee_deposit_keeps_the_fee_cap() {
        let mock = mock_with(&[], &[]);
        let mut profile = zone_profile_for_url(&spawn_mock_zone(mock));
        profile.max_fee_mutez = 1;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.json");
        let path = path.to_str().unwrap();
        let mut w = test_wallet(3);
        w.addr_counter = 1;
        save_wallet(path, &w).unwrap();
        let e = cmd_deposit_token(
            path,
            &profile,
            ERC20_REF,
            TokenAmount::Base("1000000000000".into()),
            None,
            None,
        )
        .unwrap_err();
        assert!(
            e.contains("max_fee_mutez") && e.contains("--fee-deposit"),
            "{e}"
        );
        assert_eq!(load_wallet(path).unwrap().addr_counter, 1, "no pool made");
        cmd_deposit_token(
            path,
            &profile,
            ERC20_REF,
            TokenAmount::Base("1000000000000".into()),
            Some(5_000),
            None,
        )
        .unwrap();
        let w = load_wallet(path).unwrap();
        assert_eq!(w.pending_deposits[1].amount, 5_000);
        // A --source that is neither an alias nor an address is refused
        // before anything is made.
        assert!(cmd_deposit_token(
            path,
            &profile,
            FA2_REF,
            TokenAmount::Base("10".into()),
            Some(0),
            Some("tz1x;id"),
        )
        .is_err());
        assert_eq!(load_wallet(path).unwrap().addr_counter, 2);
    }

    /// Claims are read for the wallet's unshield recipients and for extra
    /// recipients of the matching runtime; empty claims are not listed.
    #[test]
    fn claims_are_listed_from_the_zone() {
        let erc20 = TokenAsset::parse_ref(ERC20_REF).unwrap();
        let fa2 = TokenAsset::parse_ref(FA2_REF).unwrap();
        let mock = mock_with(
            &[&erc20, &fa2],
            &[
                (&erc20, EVM_ALICE, 7),
                (&fa2, TZ_ALICE, u128::from(u64::MAX)),
            ],
        );
        let profile = zone_profile_for_url(&spawn_mock_zone(mock));
        let zone = zone::zone_state(&profile);
        let block = zone.head().unwrap();
        let known = registered_assets(&zone, block).unwrap();
        assert_eq!(known.len(), 2);

        let mut w = test_wallet(1);
        w.claim_recipients.push(ClaimRecipient {
            asset_id: erc20.asset_id(),
            recipient: EVM_ALICE.into(),
        });
        // A recipient with nothing to claim.
        w.claim_recipients.push(ClaimRecipient {
            asset_id: erc20.asset_id(),
            recipient: "ethereum:0x2222222222222222222222222222222222222222".into(),
        });
        let pairs = claim_pairs(&w, &known, &[]).unwrap();
        assert_eq!(pairs.len(), 2);
        let claims = pending_claims(&zone, block, &pairs).unwrap();
        assert_eq!(
            claims,
            vec![PendingClaim {
                asset_id: erc20.asset_id(),
                recipient: EVM_ALICE.into(),
                units: 7,
            }]
        );
        // An extra Tezos recipient (bare address, qualified) is looked up
        // for the FA2 asset only.
        let pairs =
            claim_pairs(&w, &known, &["tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx".into()]).unwrap();
        assert_eq!(pairs.len(), 3);
        assert_eq!(pairs[2], (fa2.asset_id(), TZ_ALICE.to_string()));
        let claims = pending_claims(&zone, block, &pairs).unwrap();
        assert_eq!(claims.len(), 2);
        assert_eq!(claims[1].units, u128::from(u64::MAX));
        assert!(claim_pairs(&w, &known, &["not an address".into()]).is_err());
    }

    /// The token commands end to end against a mock zone: track a token,
    /// prepare deposits (the token pool and the tez pool for its fees share
    /// one pubkey_hash), top a pool up, and build a claim.
    #[test]
    fn token_commands_run_against_a_mock_zone() {
        let erc20 = TokenAsset::parse_ref(ERC20_REF).unwrap();
        let fa2 = TokenAsset::parse_ref(FA2_REF).unwrap();
        let mock = mock_with(&[&fa2], &[(&fa2, TZ_ALICE, 5)]);
        let profile = zone_profile_for_url(&spawn_mock_zone(mock));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.json");
        let path = path.to_str().unwrap();
        // Three prederived addresses, one in use: deposits take the others.
        let mut w = test_wallet(3);
        w.addr_counter = 1;
        save_wallet(path, &w).unwrap();

        cmd_token_add(
            path,
            "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
            None,
            Some(18),
            Some("usdc".into()),
        )
        .unwrap();
        let w = load_wallet(path).unwrap();
        assert_eq!(w.tokens.len(), 1);
        assert_eq!(w.tokens[0].asset_ref, ERC20_REF);
        assert_eq!(
            resolve_asset_arg(path, Some("usdc")).unwrap(),
            erc20.asset_id()
        );

        // ERC-20: 1.5 tokens, fees deposited in tez into the same pool.
        cmd_deposit_token(
            path,
            &profile,
            "usdc",
            TokenAmount::Tokens("1.5".into()),
            Some(2_000),
            None,
        )
        .unwrap();
        let w = load_wallet(path).unwrap();
        assert_eq!(w.pending_deposits.len(), 2);
        let (token_pool, tez_pool) = (&w.pending_deposits[0], &w.pending_deposits[1]);
        assert_eq!(token_pool.asset_id, erc20.asset_id());
        assert_eq!(token_pool.amount, 1_500_000, "units of 10^12");
        assert_eq!(tez_pool.asset_id, ASSET_TEZ);
        assert_eq!(tez_pool.amount, 2_000);
        assert_eq!(token_pool.pubkey_hash, tez_pool.pubkey_hash);
        assert_eq!(token_pool.blind, tez_pool.blind);
        assert_eq!(w.addr_counter, 2);
        let pkh = token_pool.pubkey_hash;

        // Below one unit: refused before a pool is made.
        assert!(cmd_deposit_token(
            path,
            &profile,
            "usdc",
            TokenAmount::Base("999".into()),
            Some(0),
            None
        )
        .is_err());
        // FA2 without the owning account: refused before a pool is made.
        assert!(cmd_deposit_token(
            path,
            &profile,
            FA2_REF,
            TokenAmount::Base("10".into()),
            Some(0),
            None
        )
        .is_err());
        assert_eq!(load_wallet(path).unwrap().addr_counter, 2);
        // FA2 with it, no tez for the fees: one pool, and the asset tracked.
        cmd_deposit_token(
            path,
            &profile,
            FA2_REF,
            TokenAmount::Base("10".into()),
            Some(0),
            Some("tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx"),
        )
        .unwrap();
        let w = load_wallet(path).unwrap();
        assert_eq!(w.pending_deposits.len(), 3);
        assert_eq!(w.pending_deposits[2].asset_id, fa2.asset_id());
        assert_eq!(w.pending_deposits[2].amount, 10);
        assert_eq!(w.tokens.len(), 2);
        let fa2_pkh = w.pending_deposits[2].pubkey_hash;

        // Tez for the fees of the FA2 pool, then more for the ERC-20 one.
        cmd_deposit_top_up(path, &profile, &hex::encode(fa2_pkh), 700).unwrap();
        cmd_deposit_top_up(path, &profile, &hex::encode(pkh), 300).unwrap();
        let w = load_wallet(path).unwrap();
        assert_eq!(w.pending_deposits.len(), 4);
        assert_eq!(w.pending_deposits[3].asset_id, ASSET_TEZ);
        assert_eq!(w.pending_deposits[3].pubkey_hash, fa2_pkh);
        assert_eq!(w.pending_deposits[3].amount, 700);
        assert_eq!(w.pending_deposits[1].amount, 2_300);
        assert!(cmd_deposit_top_up(path, &profile, &"00".repeat(32), 1).is_err());

        // Claims: the FA2 claim of the mock zone, by asset_ref or id.
        cmd_claim(path, &profile, FA2_REF, TZ_ALICE, None, Some("alice")).unwrap();
        cmd_claim(
            path,
            &profile,
            &hex::encode(fa2.asset_id()),
            "tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx",
            None,
            None,
        )
        .unwrap();
        assert!(
            cmd_claim(path, &profile, "usdc", EVM_ALICE, None, None).is_err(),
            "no claim"
        );
        assert!(
            cmd_claim(path, &profile, FA2_REF, EVM_ALICE, None, None).is_err(),
            "wrong runtime"
        );
        // The claim paid elsewhere, sent by the recipient.
        let bob = "tz1burnburnburnburnburnburnburjAYjjX";
        cmd_claim(path, &profile, FA2_REF, TZ_ALICE, Some(bob), None).unwrap();
        cmd_claim(path, &profile, FA2_REF, TZ_ALICE, Some(bob), Some("alice")).unwrap();
        assert!(
            cmd_claim(path, &profile, FA2_REF, TZ_ALICE, Some(bob), Some(bob)).is_err(),
            "only the recipient sends a claim_to"
        );
        assert!(
            cmd_claim(path, &profile, FA2_REF, TZ_ALICE, Some("0x11"), None).is_err(),
            "an FA2 claim is paid to a Tezos address"
        );
        cmd_claims(path, &profile, &[TZ_ALICE.into()]).unwrap();
        cmd_token_list(path).unwrap();
    }

    /// A token unshield is checked against the zone before any key is used:
    /// the asset is registered, the recipient is of its home runtime, and
    /// the claim stays under the cap.
    #[test]
    fn token_unshields_are_prechecked_against_the_zone() {
        let erc20 = TokenAsset::parse_ref(ERC20_REF).unwrap();
        let fa2 = TokenAsset::parse_ref(FA2_REF).unwrap();
        let unregistered =
            TokenAsset::parse_ref("ethereum:0x3333333333333333333333333333333333333333;k=0")
                .unwrap();
        let mock = mock_with(
            &[&erc20, &fa2],
            &[(&erc20, EVM_ALICE, u128::from(u64::MAX) - 10)],
        );
        let profile = zone_profile_for_url(&spawn_mock_zone(mock));
        let zone = zone::zone_state(&profile);
        let block = zone.head().unwrap();
        assert_eq!(
            token_unshield_precheck(&zone, block, &ASSET_TEZ, EVM_ALICE, 5, 0).unwrap(),
            None
        );
        assert_eq!(
            token_unshield_precheck(&zone, block, &erc20.asset_id(), EVM_ALICE, 10, 0).unwrap(),
            Some(erc20.clone())
        );
        let e =
            token_unshield_precheck(&zone, block, &erc20.asset_id(), EVM_ALICE, 11, 0).unwrap_err();
        assert!(e.contains("cap"), "{e}");
        let e =
            token_unshield_precheck(&zone, block, &erc20.asset_id(), TZ_ALICE, 1, 0).unwrap_err();
        assert!(e.contains("`ethereum:` recipient"), "{e}");
        assert!(token_unshield_precheck(&zone, block, &fa2.asset_id(), TZ_ALICE, 1, 0).is_ok());
        assert!(token_unshield_precheck(&zone, block, &fa2.asset_id(), EVM_ALICE, 1, 0).is_err());
        let e = token_unshield_precheck(&zone, block, &unregistered.asset_id(), EVM_ALICE, 1, 0)
            .unwrap_err();
        assert!(e.contains("not registered"), "{e}");
        // The claims of unshields still in flight count against the cap.
        assert!(token_unshield_precheck(&zone, block, &erc20.asset_id(), EVM_ALICE, 4, 6).is_ok());
        let e =
            token_unshield_precheck(&zone, block, &erc20.asset_id(), EVM_ALICE, 4, 7).unwrap_err();
        assert!(e.contains("cap") && e.contains("in flight"), "{e}");
    }
}
