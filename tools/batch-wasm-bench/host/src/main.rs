//! `host <guest.wasm> batch|single <input>...`: for each input, the WASM instructions (wasmtime fuel) the guest's
//! `verify_batch` or `verify_single` takes, whether it accepted, and the wall time under wasmtime.

use anyhow::{bail, Context, Result};
use std::time::Instant;
use wasmtime::{Config, Engine, Instance, Module, Store};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [wasm, kind, inputs @ ..] = &args[..] else {
        bail!("usage: host <guest.wasm> batch|single <input>...");
    };
    let export = match kind.as_str() {
        "batch" => "verify_batch",
        "single" => "verify_single",
        _ => bail!("batch or single"),
    };
    let mut config = Config::new();
    config.consume_fuel(true);
    let engine = Engine::new(&config)?;
    let module = Module::from_file(&engine, wasm)?;
    for path in inputs {
        let bytes = std::fs::read(path).with_context(|| path.clone())?;
        // A fresh instance per input: the guests' bytecodes are decompressed on first use, as in a kernel run.
        let mut store = Store::new(&engine, ());
        store.set_fuel(u64::MAX)?;
        let instance = Instance::new(&mut store, &module, &[])?;
        let alloc = instance.get_typed_func::<u32, u32>(&mut store, "alloc")?;
        let verify = instance.get_typed_func::<(u32, u32), i32>(&mut store, export)?;
        let memory = instance
            .get_memory(&mut store, "memory")
            .context("memory")?;
        let ptr = alloc.call(&mut store, bytes.len() as u32)?;
        memory.write(&mut store, ptr as usize, &bytes)?;
        let before = store.get_fuel()?;
        let start = Instant::now();
        let ok = verify.call(&mut store, (ptr, bytes.len() as u32))?;
        let time = start.elapsed();
        let fuel = before - store.get_fuel()?;
        // Again in the same instance: what is left once the bytecodes are loaded (decompressed and prepared).
        let before = store.get_fuel()?;
        let again = verify.call(&mut store, (ptr, bytes.len() as u32))?;
        let warm = before - store.get_fuel()?;
        assert_eq!(ok, again);
        println!(
            "{path}: {} bytes, {}, {fuel} instructions ({:.3e}; {:.3e} with the bytecodes loaded), {:.2?}, memory {} MiB",
            bytes.len(),
            if ok == 1 { "VALID" } else { "INVALID" },
            fuel as f64,
            warm as f64,
            time,
            memory.data_size(&store) >> 20
        );
    }
    Ok(())
}
