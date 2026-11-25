//! Generates a minimal, loadable ELF proxy shared object: an `ET_DYN` with a
//! soname and a `DT_NEEDED` for each dependency, so the loader auto-loads them
//! when the proxy is loaded.
//!
//! ```text
//! cargo run --example elf_proxy -- <output.so> <soname> <needed.so>...
//! ```
//!
//! ELF symbol scope is flat, so a program linked against the proxy resolves the
//! dependencies' symbols transitively through the `DT_NEEDED` — a proxy that is
//! `NEEDED [libfoo_orig.so, libpayload.so]` keeps a program that expected
//! `libfoo.so` working while also pulling in `libpayload.so`.
//!
//! Verify the result loads:
//!
//! ```text
//! readelf -d output.so
//! python3 -c "import ctypes; ctypes.CDLL('./output.so')"   # deps must be findable
//! ```

use std::{env, error::Error};

use pewter::elf::{ElfClass, ElfImageDef, ElfMachine};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [output, soname, needed @ ..] = args.as_slice() else {
        return Err("usage: elf_proxy <output.so> <soname> <needed.so>...".into());
    };
    if needed.is_empty() {
        return Err("give at least one DT_NEEDED dependency".into());
    }

    let needed: Vec<&str> = needed.iter().map(String::as_str).collect();
    let proxy = ElfImageDef::dynamic_proxy(ElfClass::Elf64, ElfMachine::X86_64, soname, &needed)?;
    std::fs::write(output, &proxy)?;

    println!(
        "wrote {output} ({} bytes): soname {soname}, NEEDED {}",
        proxy.len(),
        needed.join(", "),
    );
    Ok(())
}
