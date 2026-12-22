//! `host <guest.wasm> <input>...`: for each input (`verify_batch`'s format: `u32` member-list length, the member
//! list, the batch message), one line: the input, its bytes, the result, the WASM instructions (wasmtime fuel) of one
//! `verify_batch` in a fresh instance, and with a fail-open guest its counters (value checks let through, the first's
//! code, bytes read past the proof's end, front and back bytes, bytes left between the cursors).

use anyhow::{bail, Context, Result};
use std::time::Instant;
use wasmtime::{Config, Engine, Instance, Module, Store};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [wasm, inputs @ ..] = &args[..] else {
        bail!("usage: host <guest.wasm> <input>...");
    };
    let mut config = Config::new();
    config.consume_fuel(true);
    let engine = Engine::new(&config)?;
    let module = Module::from_file(&engine, wasm)?;
    for path in inputs {
        let bytes = std::fs::read(path).with_context(|| path.clone())?;
        let mut store = Store::new(&engine, ());
        store.set_fuel(u64::MAX)?;
        let instance = Instance::new(&mut store, &module, &[])?;
        let alloc = instance.get_typed_func::<u32, u32>(&mut store, "alloc")?;
        let verify = instance.get_typed_func::<(u32, u32), i32>(&mut store, "verify_batch")?;
        let memory = instance.get_memory(&mut store, "memory").context("memory")?;
        let ptr = alloc.call(&mut store, bytes.len() as u32)?;
        memory.write(&mut store, ptr as usize, &bytes)?;
        let before = store.get_fuel()?;
        let start = Instant::now();
        let result = verify.call(&mut store, (ptr, bytes.len() as u32));
        let time = start.elapsed();
        let fuel = before - store.get_fuel()?;
        let outcome = match result {
            Ok(1) => "VALID".to_string(),
            Ok(_) => "INVALID".to_string(),
            Err(e) => format!("TRAP({})", e.to_string().lines().next().unwrap_or("")),
        };
        let counters = match instance.get_typed_func::<u32, u64>(&mut store, "failopen") {
            Ok(f) => {
                let c: Vec<u64> = (0..6).map(|i| f.call(&mut store, i).unwrap()).collect();
                format!(
                    " failopen: failed={} first={} deficit={} front={} back={} left={}",
                    c[0], c[1], c[2], c[3], c[4], c[5]
                )
            }
            Err(_) => String::new(),
        };
        println!(
            "{path}\t{}\t{outcome}\t{fuel}\t{:.4e}\t{:.2?}\tmem {} MiB{counters}",
            bytes.len(),
            fuel as f64,
            time,
            memory.data_size(&store) >> 20
        );
    }
    Ok(())
}
