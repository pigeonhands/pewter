//! Adds a section to an existing PE file (`.exe`/`.dll`) and patches bytes in
//! it by RVA, keeping everything else (DOS stub, section order, overlay) as is.
//!
//! ```text
//! cargo run --example pe_add_section -- <input.exe> <output.exe> [text]
//! ```
//!
//! `write_file` recalculates the header sizes, section offsets and checksum.
//! Verify:
//!
//! ```text
//! objdump -h output.exe      # the new .extra section is listed
//! ```

use std::{env, error::Error};

use pewter::pe::{definition::PEImageDef, sections::SectionFlags};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [input, output, text @ ..] = args.as_slice() else {
        return Err("usage: pe_add_section <input.exe> <output.exe> [text]".into());
    };
    let text = text.first().map(String::as_str).unwrap_or("hello");

    let data = std::fs::read(input)?;
    let mut image = PEImageDef::parse(&data)?;

    let rva = image
        .new_section(
            ".extra",
            SectionFlags::CNT_INITIALIZED_DATA | SectionFlags::MEM_READ,
        )
        .add_data(text.as_bytes()) as u32;
    // Patch bytes in place by RVA: upper-case the first byte of the new section.
    if let Some(first) = text.as_bytes().first() {
        image.write_at_rva(rva, &[first.to_ascii_uppercase()])?;
    }

    std::fs::write(output, image.write_file()?)?;
    println!(
        "wrote {output}: added .extra ({} bytes) at RVA {rva:#x}",
        text.len()
    );
    Ok(())
}
