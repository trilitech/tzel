//! Proving cost of the guest per statement, input count and rate: `PROVER=stable|experimental`, `ZK=1` (zk mode,
//! stable prover only), `REPEAT` (default
//! 3, the median kept), `RATES` (default `1,2,3,4`), `INPUTS` (default `1,2,3,4,5`), `KINDS` (default
//! `transfer,unshield,shield`).

use tzel_circuit::notes::{GUEST, Statement};
use tzel_circuit::sample::{self, Seeded};
use tzel_circuit::{Measured, compile, prove_and_verify, prove_and_verify_zk};

fn list<T: std::str::FromStr>(var: &str, default: &str) -> Vec<T>
where
    T::Err: std::fmt::Debug,
{
    let s = std::env::var(var).unwrap_or_else(|_| default.to_string());
    s.split(',').map(|x| x.parse().unwrap()).collect()
}

fn bench(label: &str, tx: &impl Statement) {
    let repeat: usize = list("REPEAT", "3")[0];
    let experimental = std::env::var("PROVER").is_ok_and(|p| p == "experimental");
    let zk = std::env::var("ZK").is_ok_and(|z| z == "1");
    assert!(!(zk && experimental), "zk mode runs on the stable prover only");
    tx.check().expect("a valid statement");
    let program = compile(GUEST, &tx.replacements());
    let (streams, pi) = (tx.streams(), tx.public_outputs().public_input());
    for rate in list::<usize>("RATES", "1,2,3,4") {
        let mut runs: Vec<Measured> = (0..repeat)
            .map(|_| {
                if zk {
                    prove_and_verify_zk(&program, &streams, pi, rate)
                } else if experimental {
                    prove_and_verify::<experimental_dispatch::ExperimentalProver>(&program, &streams, pi, rate)
                } else {
                    prove_and_verify::<lean_vm_core::StableProver>(&program, &streams, pi, rate)
                }
            })
            .collect::<Result<_, _>>()
            .unwrap();
        runs.sort_by_key(|m| m.prove);
        let mode = if zk { "zk" } else { "plain" };
        println!("{label}, {mode}, rate 1/{}: {}", 1 << rate, runs[repeat / 2]);
    }
}

fn main() {
    let inputs: Vec<usize> = list("INPUTS", "1,2,3,4,5");
    for kind in list::<String>("KINDS", "transfer,unshield,shield") {
        match kind.as_str() {
            "transfer" => inputs
                .iter()
                .for_each(|&n| bench(&format!("transfer {n} inputs"), &sample::random_transfer(n as u64, n))),
            "unshield" => inputs
                .iter()
                .for_each(|&n| bench(&format!("unshield {n} inputs"), &sample::random_unshield(n as u64, n))),
            "shield" => {
                let mut rng = Seeded::new(1);
                let (domain, asset) = (rng.value(), rng.value());
                bench("shield", &sample::shield(&mut rng, domain, 400_000, asset, 100_000, 1));
            }
            other => panic!("unknown kind {other}"),
        }
    }
}
