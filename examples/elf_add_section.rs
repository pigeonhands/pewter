//! Add a non-`ALLOC` section (metadata, a note, embedded data) to an existing
//! ELF, preserving its loaded image so it still loads.
//!
//! ```text
//! cargo run --example elf_add_section -- <input.so> <output.so> <.name> [text]
//! ```
//!
//! The new section data and a rebuilt section table are appended after the
//! original content; no `PT_LOAD` segment moves. Verify:
//!
//! ```text
//! readelf -S output.so | grep .name
//! python3 -c "import ctypes; ctypes.CDLL('./output.so')"   # still loads
//! ```

use std::{env, error::Error};

use pewter::elf::{SectionFlags, SectionType};
use pewter::image::AnyImage;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [input, output, name, text @ ..] = args.as_slice() else {
        return Err("usage: elf_add_section <input.so> <output.so> <.name> [text]".into());
    };
    let payload = text.first().cloned().unwrap_or_default().into_bytes();

    let data = std::fs::read(input)?;
    let mut image = AnyImage::load(&data)?;
    let elf = image.as_elf_mut().ok_or("input is not an ELF")?;
    elf.add_section(
        name,
        SectionType::Note,
        SectionFlags::empty(),
        payload.clone(),
    )?;
    std::fs::write(output, image.write_file()?)?;

    println!(
        "wrote {output}: added section {name} ({} bytes) to {input}",
        payload.len(),
    );
    Ok(())
}
