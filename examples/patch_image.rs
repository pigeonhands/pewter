//! Adds a section to an existing PE or ELF file with the same, format-agnostic
//! code: `AnyImage` loads either, `add_section` appends a readable section, and
//! `write_file` serialises the result.
//!
//! ```text
//! cargo run --example patch_image -- <input> <output> <.name> [text]
//! ```
//!
//! The section is read-only data holding `text` (empty by default). Verify:
//!
//! ```text
//! objdump -h output          # PE or ELF: the new section is listed
//! ```

use std::{env, error::Error};

use pewter::image::{AnyImage, SectionPermissions};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [input, output, name, text @ ..] = args.as_slice() else {
        return Err("usage: patch_image <input> <output> <.name> [text]".into());
    };
    let payload = text.first().map(String::as_bytes).unwrap_or_default();

    let data = std::fs::read(input)?;
    let mut image = AnyImage::load(&data)?;
    let format = if image.as_pe_mut().is_some() {
        "PE"
    } else {
        "ELF"
    };

    let vaddr = image.add_section(name, payload, SectionPermissions::ReadOnly)?;
    std::fs::write(output, image.write_file()?)?;

    println!(
        "wrote {output}: added {format} section {name} ({} bytes) at vaddr {vaddr:#x}",
        payload.len(),
    );
    Ok(())
}
