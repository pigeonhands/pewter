//! Add a section to an existing ELF, preserving its loaded image so it still
//! loads. A plain section is non-`ALLOC` (metadata, a note, embedded data);
//! with `--alloc` it is a loadable section with a fresh virtual address and a
//! new `PT_LOAD`.
//!
//! ```text
//! cargo run --example elf_add_section -- <input.so> <output.so> <.name> [text] [--alloc]
//! ```
//!
//! The new data and a rebuilt section table are appended after the original
//! content; `--alloc` also relocates the program-header table to add the
//! `PT_LOAD`. Either way the original segments don't move. Verify:
//!
//! ```text
//! readelf -S output.so | grep .name
//! python3 -c "import ctypes; ctypes.CDLL('./output.so')"   # still loads
//! ```

use std::{env, error::Error};

use pewter::elf::{SectionFlags, SectionType};
use pewter::image::AnyImage;

fn main() -> Result<(), Box<dyn Error>> {
    let mut args: Vec<String> = env::args().skip(1).collect();
    let alloc = args.iter().any(|a| a == "--alloc");
    args.retain(|a| a != "--alloc");
    let [input, output, name, text @ ..] = args.as_slice() else {
        return Err(
            "usage: elf_add_section <input.so> <output.so> <.name> [text] [--alloc]".into(),
        );
    };
    let payload = text.first().cloned().unwrap_or_default().into_bytes();

    let (section_type, flags) = if alloc {
        (SectionType::ProgBits, SectionFlags::ALLOC)
    } else {
        (SectionType::Note, SectionFlags::empty())
    };

    let data = std::fs::read(input)?;
    let mut image = AnyImage::load(&data)?;
    let elf = image.as_elf_mut().ok_or("input is not an ELF")?;
    let vaddr = elf.add_raw_section(name, section_type, flags, payload.clone())?;
    std::fs::write(output, image.write_file()?)?;

    let placed = if alloc {
        format!(" at vaddr {vaddr:#x} (new PT_LOAD)")
    } else {
        String::new()
    };
    println!(
        "wrote {output}: added section {name} ({} bytes){placed} to {input}",
        payload.len(),
    );
    Ok(())
}
