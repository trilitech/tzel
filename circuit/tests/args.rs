//! The argument files the wallet writes parse into the statements they encode.

use tzel_circuit::args::{NO_PRIMARY_ASSET, Witness, parse_args, parse_hex_felt};
use tzel_circuit::hashes::{Value, kind};
use tzel_circuit::notes::{Input, Output, Statement};
use tzel_circuit::sample::{self, Seeded};

fn felt(v: &Value) -> String {
    let be: String = v.iter().rev().map(|b| format!("{b:02x}")).collect();
    format!("0x{be}")
}

fn num(x: u64) -> String {
    format!("0x{x:x}")
}

fn seed(id: &[u8; 16]) -> String {
    let mut v = [0; 32];
    v[..16].copy_from_slice(id);
    felt(&v)
}

fn with_len(mut body: Vec<String>) -> Vec<String> {
    body.insert(0, num(body.len() as u64));
    body
}

fn inputs(a: &mut Vec<String>, inputs: &[Input]) {
    for i in inputs {
        a.extend([
            felt(&i.nullifier()),
            felt(&i.nk_spend),
            felt(&i.auth_root),
            seed(&i.auth_id),
            num(u64::from(i.sig.q)),
            felt(&i.d_j),
            num(i.v),
            felt(&i.rseed),
            num(i.pos),
        ]);
    }
    for i in inputs {
        a.extend(i.cm_siblings.iter().map(felt));
    }
    for i in inputs {
        a.extend(i.sig.siblings.iter().map(felt));
    }
    for i in inputs {
        a.push(felt(&i.sig.c));
        a.extend(i.sig.y.iter().map(felt));
    }
    a.extend(inputs.iter().map(|i| felt(&i.asset)));
}

fn tail(a: &mut Vec<String>, o: &Output) {
    a.extend([
        felt(&o.d_j),
        num(o.v),
        felt(&o.rseed),
        felt(&o.auth_root),
        seed(&o.auth_id),
        felt(&o.nk_tag),
        felt(&o.memo_ct_hash),
        felt(&o.asset),
    ]);
}

fn same(a: &impl Statement, b: &Witness) {
    let (a, b) = (a.check().unwrap(), b.check().unwrap());
    assert_eq!((a.kind, a.n_inputs, a.sighash()), (b.kind, b.n_inputs, b.sighash()));
}

#[test]
fn transfer_args_parse() {
    for n in [1, 3] {
        let t = sample::random_transfer(10 + n as u64, n);
        let mut a = vec![num(n as u64), felt(&t.auth_domain), felt(&t.root), num(t.fee)];
        inputs(&mut a, &t.inputs);
        for o in &t.outputs {
            a.push(felt(&o.cm()));
            tail(&mut a, o);
        }
        a.push(felt(&t.primary_non_tez_asset));
        let args = with_len(a);
        same(&t, &parse_args(kind::TRANSFER, &args).unwrap());

        // A wrong nullifier, a non-canonical seed, a wrong length: refused.
        let mut bad = args.clone();
        bad[5] = felt(&[7; 32]);
        assert!(parse_args(kind::TRANSFER, &bad).is_err());
        let mut bad = args.clone();
        bad[8] = felt(&[7; 32]);
        assert!(parse_args(kind::TRANSFER, &bad).is_err());
        let mut bad = args.clone();
        bad.pop();
        assert!(parse_args(kind::TRANSFER, &bad).is_err());
    }
}

#[test]
fn unshield_args_parse() {
    let u = sample::random_unshield(21, 2);
    let mut a = vec![
        num(2),
        felt(&u.auth_domain),
        felt(&u.root),
        num(u.v_pub),
        num(u.fee),
        felt(&u.recipient),
    ];
    inputs(&mut a, &u.inputs);
    for slot in &u.change {
        a.push(num(u64::from(slot.has_change)));
        tail(&mut a, &slot.note);
    }
    tail(&mut a, &u.fee_note);
    a.extend([felt(&u.asset_pub), felt(&u.primary_non_tez_asset)]);
    same(&u, &parse_args(kind::UNSHIELD, &with_len(a)).unwrap());
}

#[test]
fn shield_args_parse() {
    let mut rng = Seeded::new(5);
    let (domain, asset) = (rng.value(), rng.value());
    let s = sample::shield(&mut rng, domain, 400_000, asset, 100_000, 3);
    let (n, p) = (&s.note, &s.producer);
    let mut a = vec![
        felt(&s.auth_domain),
        felt(&s.pubkey_hash),
        num(n.v),
        num(s.fee),
        num(p.v),
        felt(&n.cm()),
        felt(&p.cm()),
        felt(&n.memo_ct_hash),
        felt(&p.memo_ct_hash),
        felt(&n.auth_root),
        seed(&n.auth_id),
        felt(&n.nk_tag),
        felt(&n.d_j),
        felt(&n.rseed),
        felt(&s.blind),
        num(u64::from(s.sig.q)),
        felt(&s.sig.c),
    ];
    a.extend(s.sig.y.iter().map(felt));
    a.extend(s.sig.siblings.iter().map(felt));
    a.extend([
        felt(&p.auth_root),
        seed(&p.auth_id),
        felt(&p.nk_tag),
        felt(&p.d_j),
        felt(&p.rseed),
        felt(&n.asset),
        felt(&[0; 32]),
    ]);
    let args = with_len(a);
    same(&s, &parse_args(kind::SHIELD, &args).unwrap());
    let mut bad = args.clone();
    bad[11] = format!("0x01{}", &args[11][4..]);
    assert!(
        parse_args(kind::SHIELD, &bad).is_err(),
        "a seed with a nonzero high half is refused"
    );
}

#[test]
fn a_missing_primary_asset_is_replaced() {
    let mut t = sample::random_transfer(3, 1);
    t.primary_non_tez_asset = [0; 32];
    let mut a = vec![num(1), felt(&t.auth_domain), felt(&t.root), num(t.fee)];
    inputs(&mut a, &t.inputs);
    for o in &t.outputs {
        a.push(felt(&o.cm()));
        tail(&mut a, o);
    }
    a.push(felt(&[0; 32]));
    let Witness::Transfer(parsed) = parse_args(kind::TRANSFER, &with_len(a)).unwrap() else {
        panic!()
    };
    assert_eq!(parsed.primary_non_tez_asset, NO_PRIMARY_ASSET);
}

#[test]
fn felts_are_big_endian_hex() {
    let v = parse_hex_felt("0x0102").unwrap();
    assert_eq!((v[0], v[1], v[2]), (2, 1, 0));
    assert!(parse_hex_felt(&format!("0x{}", "1".repeat(65))).is_err());
}
