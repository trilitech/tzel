//! Differential test: the Lean `Impl` model vs the leanVM TzEL guest.
//!
//! Generates random inputs (including fully valid shield / transfer / unshield
//! witnesses with real LMS signatures and consistent Merkle paths, plus
//! single-word mutations of them), runs them through the guest's own Rust code
//! (`tzel_guest::exact`, built for the host) and through the Lean executable
//! `lake exe tzel-conformance`, and requires identical results: the same hash
//! values, the same accept/reject decision, the same `TzelError` variant, and
//! the same public outputs.
//!
//! Usage: `cargo run --release -- [path/to/tzel-conformance] [cases] [seed]`
//! (defaults: `../.lake/build/bin/tzel-conformance`, 60, time-based seed).

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use tzel_guest::exact::*;
use tzel_guest::{ASSET_TEZ, Felt, MAX_INPUTS, TzelError, ZERO, u64_to_felt};

// ---------------------------------------------------------------- utilities

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn felt(&mut self) -> Felt {
        [self.next(), self.next(), self.next(), self.next()]
    }
    fn felt251(&mut self) -> Felt {
        let mut f = self.felt();
        f[3] &= 0x07FF_FFFF_FFFF_FFFF;
        f
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn coin(&mut self) -> bool {
        self.next() & 1 == 1
    }
}

fn hex(f: &Felt) -> String {
    f.iter().flat_map(|w| w.to_le_bytes()).map(|b| format!("{b:02x}")).collect()
}

fn hexs(fs: &[Felt]) -> String {
    fs.iter().map(hex).collect::<Vec<_>>().join(" ")
}

fn words_hex(ws: &[u64]) -> String {
    ws.iter().map(|w| format!("{w:016x}")).collect::<Vec<_>>().join(" ")
}

/// The `repr(C)` word image of a guest witness struct (what `main.rs` reads).
fn as_words<T>(t: &T) -> Vec<u64> {
    assert_eq!(size_of::<T>() % 8, 0);
    // SAFETY: the guest witness structs are `repr(C)` of u64 words without padding.
    unsafe { std::slice::from_raw_parts(t as *const T as *const u64, size_of::<T>() / 8) }.to_vec()
}

fn from_words<T: Copy>(ws: &[u64]) -> T {
    assert_eq!(ws.len() * 8, size_of::<T>());
    // SAFETY: as above; every bit pattern is a valid value of these structs.
    unsafe { std::ptr::read_unaligned(ws.as_ptr() as *const T) }
}

fn res<T>(r: Result<T, TzelError>, ok: impl FnOnce(T) -> String) -> String {
    match r {
        Ok(v) => ok(v),
        Err(e) => format!("err:{e:?}"),
    }
}

struct Lean {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Lean {
    fn spawn(path: &str) -> Self {
        let mut child = Command::new(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("cannot start {path}: {e}"));
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self { _child: child, stdin, stdout }
    }
    fn query(&mut self, line: &str) -> String {
        writeln!(self.stdin, "{line}").unwrap();
        self.stdin.flush().unwrap();
        let mut out = String::new();
        self.stdout.read_line(&mut out).unwrap();
        out.trim_end().to_string()
    }
}

struct Stats {
    checks: usize,
    oks: usize,
    errs: std::collections::BTreeMap<String, usize>,
}

fn check(lean: &mut Lean, stats: &mut Stats, what: &str, cmd: &str, expected: &str) {
    let got = lean.query(cmd);
    stats.checks += 1;
    if expected.starts_with("ok") {
        stats.oks += 1;
    } else if let Some(e) = expected.strip_prefix("err:") {
        *stats.errs.entry(format!("{what}:{e}")).or_default() += 1;
    }
    if got != expected {
        let short = |s: &str| s.chars().take(300).collect::<String>();
        eprintln!("MISMATCH in {what}\n  command:  {}\n  guest:    {}\n  lean:     {}", short(cmd), short(expected), short(&got));
        std::process::exit(1);
    }
}

// ---------------------------------------------------------------- LMS keys

struct LmsKey {
    id: [u64; 2],
    seed: Felt,
    q: u32,
    x: [Felt; LMOTS_P],
    sibs: [Felt; AUTH_DEPTH],
    root: Felt,
}

fn keygen(rng: &mut Rng) -> LmsKey {
    let id = [rng.next(), rng.next()];
    let seed = [id[0], id[1], 0, 0];
    let q = rng.below(1 << AUTH_DEPTH) as u32;
    let x: [Felt; LMOTS_P] = core::array::from_fn(|_| rng.felt());
    let k = lmots_public_key_hash(&id, q, &x, &[0u8; LMOTS_P]);
    let leaf = lms_leaf(&id, q, &k);
    let sibs: [Felt; AUTH_DEPTH] = core::array::from_fn(|_| rng.felt());
    let root = lms_root_from_leaf(&id, q, &leaf, &sibs);
    LmsKey { id, seed, q, x, sibs, root }
}

fn sign(rng: &mut Rng, key: &LmsKey, msg: &Felt) -> [Felt; AUTH_SIG_FELTS] {
    loop {
        let c = rng.felt();
        let d = lmots_digits(&key.id, key.q, &c, msg);
        if lmots_verifier_steps(&d) == LMOTS_TARGET_SUM {
            let mut tpl = LmotsChainTemplate::new(&key.id);
            let mut sig = [ZERO; AUTH_SIG_FELTS];
            sig[0] = c;
            for i in 0..LMOTS_P {
                sig[1 + i] = tpl.chain(key.q, i as u16, &key.x[i], 0, u32::from(d[i]));
            }
            return sig;
        }
    }
}

// ---------------------------------------------------------------- Merkle

/// A depth-48 tree whose only non-zero leaves are `leaves` at `base + k`
/// (`base` a multiple of 8, at most 8 leaves).
fn tree(base: u64, leaves: &[Felt]) -> (Felt, Vec<[Felt; TREE_DEPTH]>) {
    let mut zh = vec![ZERO];
    for d in 0..TREE_DEPTH {
        zh.push(hash2_merkle(&zh[d], &zh[d]));
    }
    let mut levels: Vec<Vec<Felt>> = vec![(0..8).map(|k| leaves.get(k).copied().unwrap_or(ZERO)).collect()];
    for d in 0..3 {
        let prev = &levels[d];
        levels.push((0..prev.len() / 2).map(|k| hash2_merkle(&prev[2 * k], &prev[2 * k + 1])).collect());
    }
    let mut cur = levels[3][0];
    for d in 3..TREE_DEPTH {
        cur = if (base >> d) & 1 == 1 { hash2_merkle(&zh[d], &cur) } else { hash2_merkle(&cur, &zh[d]) };
    }
    let paths = (0..leaves.len())
        .map(|k| core::array::from_fn(|d| if d < 3 { levels[d][(k >> d) ^ 1] } else { zh[d] }))
        .collect();
    (cur, paths)
}

// ---------------------------------------------------------------- notes

struct SpendNote {
    key: LmsKey,
    nk: Felt,
    d_j: Felt,
    rseed: Felt,
    asset: Felt,
    v: u64,
}

impl SpendNote {
    fn new(rng: &mut Rng, asset: Felt, v: u64) -> Self {
        Self { key: keygen(rng), nk: rng.felt251(), d_j: rng.felt251(), rseed: rng.felt251(), asset, v }
    }
    fn cm(&self) -> Felt {
        let otag = owner_tag(&self.key.root, &self.key.seed, &derive_nk_tag(&self.nk));
        commit(&self.d_j, self.v, &self.asset, &derive_rcm(&self.rseed), &otag)
    }
}

/// Builds the input witnesses for `notes` (positions `base..`), signing `sighash_of(nfs)`.
/// With `dup`, input 1 re-spends input 0's note (same leaf, same nullifier),
/// correctly signed, to reach the guest's duplicate-nullifier check.
fn inputs_for(
    rng: &mut Rng,
    notes: &[SpendNote],
    dup: bool,
    sighash_of: impl FnOnce(&[Felt], &Felt) -> Felt,
) -> (Felt, Vec<InputNoteWitness>) {
    let base = rng.below(1 << (TREE_DEPTH - 3)) << 3;
    let cms: Vec<Felt> = notes.iter().map(SpendNote::cm).collect();
    let (root, paths) = tree(base, &cms);
    let src = |k: usize| if dup && k == 1 { 0 } else { k };
    let nfs: Vec<Felt> = (0..notes.len()).map(|k| nullifier(&notes[src(k)].nk, &cms[src(k)], base + src(k) as u64)).collect();
    let sighash = sighash_of(&nfs, &root);
    let ins = (0..notes.len())
        .map(|k| (src(k), &notes[src(k)]))
        .map(|(k, n)| InputNoteWitness {
            nf: nfs[k],
            nk_spend: n.nk,
            auth_root: n.key.root,
            auth_pub_seed: n.key.seed,
            auth_idx: u64::from(n.key.q),
            d_j: n.d_j,
            v: n.v,
            rseed: n.rseed,
            cm_path_idx: base + k as u64,
            asset: n.asset,
            cm_siblings: paths[k],
            auth_siblings: n.key.sibs,
            auth_sig: sign(rng, &n.key, &sighash),
        })
        .collect();
    (root, ins)
}

fn out_note(rng: &mut Rng, asset: Felt, v: u64) -> OutputNoteWitness {
    let (d_j, rseed, auth_root, auth_pub_seed, nk_tag) = (rng.felt251(), rng.felt251(), rng.felt251(), rng.felt251(), rng.felt251());
    let cm = commit(&d_j, v, &asset, &derive_rcm(&rseed), &owner_tag(&auth_root, &auth_pub_seed, &nk_tag));
    OutputNoteWitness { cm, d_j, v, rseed, auth_root, auth_pub_seed, nk_tag, memo_ct_hash: rng.felt251(), asset }
}

/// Random spend set: `n` inputs over `{tez, primary}` and total values.
fn spend_set(rng: &mut Rng, primary: &Felt) -> (Vec<SpendNote>, u64, u64) {
    let n = 1 + rng.below(MAX_INPUTS as u64) as usize;
    let mut notes = Vec::new();
    let (mut tez, mut pri) = (0u64, 0u64);
    for k in 0..n {
        let is_tez = k == 0 || *primary == ASSET_TEZ || rng.coin();
        let v = 10 + rng.below(1 << 40);
        if is_tez { tez += v } else { pri += v }
        notes.push(SpendNote::new(rng, if is_tez { ASSET_TEZ } else { *primary }, v));
    }
    (notes, tez, pri)
}

fn random_primary(rng: &mut Rng) -> Felt {
    if rng.below(4) == 0 { ASSET_TEZ } else { rng.felt251() }
}

// ---------------------------------------------------------------- circuits

fn transfer_case(rng: &mut Rng) -> Vec<u64> {
    let primary = random_primary(rng);
    let (notes, tez_in, pri_in) = spend_set(rng, &primary);
    let fee = rng.below(tez_in / 4);
    let prod = 1 + rng.below(tez_in / 4);
    let rest = tez_in - fee - prod;
    let a = rng.below(rest + 1);
    let b = rng.below(pri_in + 1);
    let mut outs = [
        out_note(rng, ASSET_TEZ, a),
        out_note(rng, ASSET_TEZ, rest - a),
        out_note(rng, if pri_in > 0 { primary } else { ASSET_TEZ }, pri_in),
        out_note(rng, ASSET_TEZ, prod),
    ];
    if pri_in > 0 && rng.coin() {
        // split the primary amount over the recipient slot and the second change slot
        outs[0] = out_note(rng, primary, b);
        outs[2] = out_note(rng, primary, pri_in - b);
        outs[1] = out_note(rng, ASSET_TEZ, rest);
    }
    if rng.below(6) == 0 {
        // a correctly committed and signed but unbalanced transfer (tez or primary lane)
        let k = 1 + rng.below(2) as usize;
        outs[k] = out_note(rng, outs[k].asset, outs[k].v + 1);
    }
    let auth_domain = rng.felt251();
    let dup = notes.len() >= 2 && rng.below(6) == 0;
    let (root, ins) = inputs_for(rng, &notes, dup, |nfs, root| {
        let mut s = sighash_fold(&u64_to_felt(0x01), &auth_domain);
        s = sighash_fold(&s, root);
        for nf in nfs {
            s = sighash_fold(&s, nf);
        }
        s = sighash_fold(&s, &u64_to_felt(fee));
        for o in &outs {
            s = sighash_fold(&s, &o.cm);
        }
        for o in &outs {
            s = sighash_fold(&s, &o.memo_ct_hash);
        }
        s
    });
    let hdr = TransferHeader { n_inputs: ins.len() as u64, auth_domain, root, fee, primary_non_tez_asset: primary, outputs: outs };
    let mut ws = as_words(&hdr);
    for i in &ins {
        ws.extend(as_words(i));
    }
    ws
}

fn transfer_expected(ws: &[u64]) -> String {
    let hn = size_of::<TransferHeader>() / 8;
    let inn = size_of::<InputNoteWitness>() / 8;
    let hdr: TransferHeader = from_words(&ws[..hn]);
    let ins: Vec<InputNoteWitness> = ws[hn..].chunks(inn).map(from_words).collect();
    res(hdr.verify(&ins), |()| {
        let mut out = vec![hdr.auth_domain, hdr.root];
        out.extend(ins.iter().map(|i| i.nf));
        out.push(u64_to_felt(hdr.fee));
        out.extend(hdr.outputs.iter().map(|o| o.cm));
        out.extend(hdr.outputs.iter().map(|o| o.memo_ct_hash));
        format!("ok {}", hexs(&out))
    })
}

fn change_slot(rng: &mut Rng, asset: Felt, v: u64, enabled: bool) -> UnshieldChangeSlot {
    if !enabled {
        return UnshieldChangeSlot { has_change: 0, d_j: ZERO, v: 0, rseed: ZERO, auth_root: ZERO, auth_pub_seed: ZERO, nk_tag: ZERO, memo_ct_hash: ZERO, asset: ZERO };
    }
    let o = out_note(rng, asset, v);
    UnshieldChangeSlot {
        has_change: 1 + rng.below(3),
        d_j: o.d_j,
        v,
        rseed: o.rseed,
        auth_root: o.auth_root,
        auth_pub_seed: o.auth_pub_seed,
        nk_tag: o.nk_tag,
        memo_ct_hash: o.memo_ct_hash,
        asset,
    }
}

fn slot_cm(c: &UnshieldChangeSlot) -> Felt {
    if c.has_change == 0 {
        ZERO
    } else {
        commit(&c.d_j, c.v, &c.asset, &derive_rcm(&c.rseed), &owner_tag(&c.auth_root, &c.auth_pub_seed, &c.nk_tag))
    }
}

fn unshield_case(rng: &mut Rng) -> Vec<u64> {
    let primary = random_primary(rng);
    let (notes, tez_in, pri_in) = spend_set(rng, &primary);
    let fee = rng.below(tez_in / 4);
    let prod = 1 + rng.below(tez_in / 4);
    let rest = tez_in - fee - prod;
    // the exit takes some of the primary amount (if any) or of the remaining tez
    let (asset_pub, v_pub, tez_change, pri_change) = if pri_in > 0 && rng.coin() {
        let v = 1 + rng.below(pri_in);
        (primary, v, rest, pri_in - v)
    } else {
        let v = 1 + rng.below(rest.max(1));
        (ASSET_TEZ, v.min(rest), rest - v.min(rest), pri_in)
    };
    // occasionally unbalanced (correctly signed): the exit asks for one unit too many
    let v_pub = if rng.below(6) == 0 { v_pub + 1 } else { v_pub };
    let en1 = tez_change > 0 || rng.coin();
    let en2 = pri_change > 0 || rng.coin();
    let c1 = change_slot(rng, ASSET_TEZ, tez_change, en1);
    let c2 = change_slot(rng, if pri_change > 0 { primary } else { ASSET_TEZ }, pri_change, en2);
    let fee_note = out_note(rng, ASSET_TEZ, prod);
    let (auth_domain, recipient) = (rng.felt251(), rng.felt251());
    let (cm1, cm2) = (slot_cm(&c1), slot_cm(&c2));
    let dup = notes.len() >= 2 && rng.below(6) == 0;
    let (root, ins) = inputs_for(rng, &notes, dup, |nfs, root| {
        let mut s = sighash_fold(&u64_to_felt(0x02), &auth_domain);
        s = sighash_fold(&s, root);
        for nf in nfs {
            s = sighash_fold(&s, nf);
        }
        for f in [u64_to_felt(v_pub), asset_pub, u64_to_felt(fee), recipient, cm1, c1.memo_ct_hash, cm2, c2.memo_ct_hash, fee_note.cm, fee_note.memo_ct_hash] {
            s = sighash_fold(&s, &f);
        }
        s
    });
    let hdr = UnshieldHeader {
        n_inputs: ins.len() as u64,
        auth_domain,
        root,
        v_pub,
        asset_pub,
        fee,
        recipient,
        primary_non_tez_asset: primary,
        change_1: c1,
        change_2: c2,
        fee_note,
    };
    let mut ws = as_words(&hdr);
    for i in &ins {
        ws.extend(as_words(i));
    }
    ws
}

fn unshield_expected(ws: &[u64]) -> String {
    let hn = size_of::<UnshieldHeader>() / 8;
    let inn = size_of::<InputNoteWitness>() / 8;
    let hdr: UnshieldHeader = from_words(&ws[..hn]);
    let ins: Vec<InputNoteWitness> = ws[hn..].chunks(inn).map(from_words).collect();
    res(hdr.verify(&ins), |(c1, c2, cf)| {
        let mut out = vec![hdr.auth_domain, hdr.root];
        out.extend(ins.iter().map(|i| i.nf));
        out.extend([
            u64_to_felt(hdr.v_pub),
            hdr.asset_pub,
            u64_to_felt(hdr.fee),
            hdr.recipient,
            c1,
            hdr.change_1.memo_ct_hash,
            c2,
            hdr.change_2.memo_ct_hash,
            cf,
            hdr.fee_note.memo_ct_hash,
        ]);
        format!("ok {}", hexs(&out))
    })
}

fn shield_case(rng: &mut Rng) -> Vec<u64> {
    let key = keygen(rng);
    let asset_new = if rng.coin() { ASSET_TEZ } else { rng.felt251() };
    let (v_note, fee, producer_fee) = (rng.below(1 << 40), rng.below(1 << 30), 1 + rng.below(1 << 30));
    let (nk_tag, d_j, rseed, blind, auth_domain) = (rng.felt251(), rng.felt251(), rng.felt251(), rng.felt251(), rng.felt251());
    let cm_new = commit(&d_j, v_note, &asset_new, &derive_rcm(&rseed), &owner_tag(&key.root, &key.seed, &nk_tag));
    let p = out_note(rng, ASSET_TEZ, producer_fee);
    let mut pkh = sighash_fold(&u64_to_felt(0x04), &auth_domain);
    for f in [key.root, key.seed, blind] {
        pkh = sighash_fold(&pkh, &f);
    }
    let (memo, pmemo) = (rng.felt251(), rng.felt251());
    let mut s = sighash_fold(&u64_to_felt(0x03), &auth_domain);
    for f in [pkh, u64_to_felt(v_note), u64_to_felt(fee), u64_to_felt(producer_fee), asset_new, ASSET_TEZ, cm_new, p.cm, memo, pmemo] {
        s = sighash_fold(&s, &f);
    }
    let tx = ShieldTx {
        auth_domain,
        pubkey_hash: pkh,
        v_note,
        fee,
        producer_fee,
        cm_new,
        cm_producer: p.cm,
        memo_ct_hash: memo,
        producer_memo_ct_hash: pmemo,
        auth_root: key.root,
        auth_pub_seed: key.seed,
        nk_tag,
        d_j,
        rseed,
        blind,
        auth_idx: u64::from(key.q),
        auth_sig: sign(rng, &key, &s),
        auth_siblings: key.sibs,
        producer_auth_root: p.auth_root,
        producer_auth_pub_seed: p.auth_pub_seed,
        producer_nk_tag: p.nk_tag,
        producer_d_j: p.d_j,
        producer_rseed: p.rseed,
        asset_new,
        asset_producer: ASSET_TEZ,
    };
    as_words(&tx)
}

fn shield_expected(ws: &[u64]) -> String {
    let tx: ShieldTx = from_words(ws);
    res(tx.verify(), |out| format!("ok {}", hexs(&out)))
}

/// Mutates one word: anywhere, or (half the time) in the first `hot` words.
fn mutate(rng: &mut Rng, ws: &mut [u64], hot: usize) {
    let k = if rng.coin() { rng.below(hot as u64) } else { rng.below(ws.len() as u64) } as usize;
    match rng.below(4) {
        0 => ws[k] = 0,
        1 => ws[k] = rng.next(),
        2 => ws[k] = ws[k].wrapping_add(1),
        _ => ws[k] ^= 1 << rng.below(64),
    }
}

// ---------------------------------------------------------------- main

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let bin = args.get(1).cloned().unwrap_or_else(|| "../.lake/build/bin/tzel-conformance".into());
    let cases: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(60);
    let seed: u64 = args.get(3).map(|s| s.parse().unwrap()).unwrap_or_else(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64
    });
    println!("difftest: lean = {bin}, cases = {cases}, seed = {seed}");
    let mut rng = Rng(seed);
    let mut lean = Lean::spawn(&bin);
    let mut st = Stats { checks: 0, oks: 0, errs: Default::default() };

    // CI smoke vector: chain step on zero inputs = BLAKE2s-256(0^55).
    let z = hex(&ZERO);
    check(&mut lean, &mut st, "smoke", &format!("chain_step {z} {z} 0 0 0"), "ef90fc0f87eefcb19db2c62cafc318efa19a08288fa32c34b2d81585b4daf30d");

    for _ in 0..cases {
        // primitive hashes
        let (a, b, c, d, e) = (rng.felt(), rng.felt(), rng.felt(), rng.felt(), rng.felt());
        let v = rng.next();
        check(&mut lean, &mut st, "commit", &format!("commit {} {v} {} {} {}", hex(&a), hex(&b), hex(&c), hex(&d)), &hex(&commit(&a, v, &b, &c, &d)));
        check(&mut lean, &mut st, "nullifier", &format!("nullifier {} {} {v}", hex(&a), hex(&b)), &hex(&nullifier(&a, &b, v)));
        check(&mut lean, &mut st, "owner_tag", &format!("owner_tag {} {} {}", hex(&a), hex(&b), hex(&e)), &hex(&owner_tag(&a, &b, &e)));
        check(&mut lean, &mut st, "derive_rcm", &format!("derive_rcm {}", hex(&a)), &hex(&derive_rcm(&a)));
        check(&mut lean, &mut st, "nk_tag", &format!("nk_tag {}", hex(&a)), &hex(&derive_nk_tag(&a)));
        check(&mut lean, &mut st, "sighash_fold", &format!("sighash_fold {} {}", hex(&a), hex(&b)), &hex(&sighash_fold(&a, &b)));

        // LM-OTS chain step and digits (arbitrary indices)
        let id = [rng.next(), rng.next()];
        let seed_f = [id[0], id[1], rng.next(), rng.next()];
        let (q, i, j) = (rng.next() as u32, rng.next() as u16, rng.next() as u32);
        let expect = LmotsChainTemplate::new(&id).step(q, i, j, &a);
        check(&mut lean, &mut st, "chain_step", &format!("chain_step {} {} {q} {i} {j}", hex(&a), hex(&seed_f)), &hex(&expect));
        let digits = lmots_digits(&id, q, &b, &c);
        let ds = digits.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(" ");
        check(&mut lean, &mut st, "lmots_digits", &format!("lmots_digits {} {q} {} {}", hex(&seed_f), hex(&b), hex(&c)), &ds);

        // Merkle membership
        let sibs: [Felt; TREE_DEPTH] = core::array::from_fn(|_| rng.felt());
        let idx = match rng.below(4) {
            0 => rng.next(),
            _ => rng.below(1 << TREE_DEPTH),
        };
        let mut root = d;
        if idx < (1 << TREE_DEPTH) && rng.coin() {
            let mut cur = a;
            for (k, s) in sibs.iter().enumerate() {
                cur = if (idx >> k) & 1 == 1 { hash2_merkle(s, &cur) } else { hash2_merkle(&cur, s) };
            }
            root = cur;
        }
        check(&mut lean, &mut st, "merkle_verify", &format!("merkle_verify {} {} {idx} {}", hex(&a), hex(&root), hexs(&sibs)), &res(merkle_verify(&a, &root, &sibs, idx), |()| "ok".into()));

        // LMS verification: valid signature, then a mutation of it
        let key = keygen(&mut rng);
        let msg = rng.felt251();
        let mut sig = sign(&mut rng, &key, &msg);
        let (mut kseed, mut kidx, mut ksibs, mut kroot) = (key.seed, u64::from(key.q), key.sibs, key.root);
        for round in 0..2 {
            let cmd = format!("lms_verify {} {} {} {kidx} {} {}", hex(&msg), hex(&kroot), hex(&kseed), hexs(&sig), hexs(&ksibs));
            check(&mut lean, &mut st, "lms_verify", &cmd, &res(lms_verify(&msg, &kroot, &kseed, kidx, &sig, &ksibs), |()| "ok".into()));
            if round == 0 {
                match rng.below(6) {
                    0 => sig[rng.below(AUTH_SIG_FELTS as u64) as usize][rng.below(4) as usize] ^= 1 << rng.below(64),
                    1 => ksibs[rng.below(AUTH_DEPTH as u64) as usize][0] ^= 1,
                    2 => kidx = if rng.coin() { kidx ^ (1 << rng.below(15)) } else { rng.next() },
                    3 => kseed[2 + rng.below(2) as usize] = 1 + rng.below(1 << 20),
                    4 => kroot[0] ^= 1,
                    _ => sig[0][0] ^= 1,
                }
            }
        }

        // whole circuits: valid witness, then mutations
        let sh = shield_case(&mut rng);
        check(&mut lean, &mut st, "shield", &format!("shield {}", words_hex(&sh)), &shield_expected(&sh));
        let hot = 30;
        for _ in 0..2 {
            let mut m = sh.clone();
            mutate(&mut rng, &mut m, hot);
            check(&mut lean, &mut st, "shield", &format!("shield {}", words_hex(&m)), &shield_expected(&m));
        }
        let tr = transfer_case(&mut rng);
        check(&mut lean, &mut st, "transfer", &format!("transfer {}", words_hex(&tr)), &transfer_expected(&tr));
        let thot = size_of::<TransferHeader>() / 8;
        for _ in 0..2 {
            let mut m = tr.clone();
            mutate(&mut rng, &mut m, thot);
            check(&mut lean, &mut st, "transfer", &format!("transfer {}", words_hex(&m)), &transfer_expected(&m));
        }
        let us = unshield_case(&mut rng);
        check(&mut lean, &mut st, "unshield", &format!("unshield {}", words_hex(&us)), &unshield_expected(&us));
        let uhot = size_of::<UnshieldHeader>() / 8;
        for _ in 0..2 {
            let mut m = us.clone();
            mutate(&mut rng, &mut m, uhot);
            check(&mut lean, &mut st, "unshield", &format!("unshield {}", words_hex(&m)), &unshield_expected(&m));
        }
        // duplicate an input (nullifier uniqueness path)
        let inn = size_of::<InputNoteWitness>() / 8;
        if tr.len() >= thot + 2 * inn {
            let mut m = tr.clone();
            let first: Vec<u64> = m[thot..thot + inn].to_vec();
            m[thot + inn..thot + 2 * inn].copy_from_slice(&first);
            check(&mut lean, &mut st, "transfer", &format!("transfer {}", words_hex(&m)), &transfer_expected(&m));
        }
    }
    println!("difftest: OK — {} checks agree ({} accepting).", st.checks, st.oks);
    for (k, n) in &st.errs {
        println!("  {k}: {n}");
    }
}
