//! Loads a PE or ELF file and prints a summary: format, machine, bitness and
//! its exports. Uses the format-agnostic `AnyImage` / `LoadedImage` API.
//!
//! ```text
//! cargo run --example simple -- [file]      # defaults to the example's own executable
//! cargo run --example simple -- /usr/lib/libc.so.6
//! ```

use std::{env, error::Error};

use pewter::image::{AnyImage, ExportLocation, LoadedImage};

const MAX_EXPORTS: usize = 10;

fn main() -> Result<(), Box<dyn Error>> {
    let path = match env::args().nth(1) {
        Some(path) => path,
        None => env::current_exe()?.to_string_lossy().into_owned(),
    };

    let data = std::fs::read(&path)?;
    let image = AnyImage::load(&data)?;

    let format = match image {
        AnyImage::Pe(_) => "PE",
        AnyImage::Elf(_) => "ELF",
    };
    let bits = if image.is_64() { 64 } else { 32 };
    println!(
        "{path}: {format}, {bits}-bit, machine {:?}",
        image.machine()
    );

    let exports = image.exports()?;
    println!("{} exports", exports.len());
    for export in exports.iter().take(MAX_EXPORTS) {
        let name = export.name.as_deref().unwrap_or("<by ordinal>");
        match &export.location {
            ExportLocation::Address(vaddr) => println!("  {name} @ {vaddr:#x}"),
            ExportLocation::Forwarder(target) => println!("  {name} -> {target}"),
        }
    }
    if exports.len() > MAX_EXPORTS {
        println!("  ... and {} more", exports.len() - MAX_EXPORTS);
    }
    Ok(())
}
