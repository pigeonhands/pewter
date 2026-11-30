//! Builds a 64-bit x86-64 ELF shared object (`ET_DYN`) from scratch with
//! `ElfImageDef`: a header and a section table holding the given sections.
//!
//! ```text
//! cargo run --example elf_new -- <output.so> [text]
//! ```
//!
//! This is a raw section container: it has no segments, so it isn't loadable.
//! For a loadable `.so`, see the `elf_proxy` example (`ElfImageDef::dynamic_proxy`).
//! Verify:
//!
//! ```text
//! readelf -h -S output.so    # ET_DYN, X86_64, with .comment and .note.pewter
//! ```

use std::{env, error::Error};

use pewter::elf::{ElfClass, ElfImageDef, ElfMachine, SectionFlags, SectionType};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [output, text @ ..] = args.as_slice() else {
        return Err("usage: elf_new <output.so> [text]".into());
    };
    let text = text
        .first()
        .map(String::as_str)
        .unwrap_or("built by pewter");

    let mut elf = ElfImageDef::new_shared(ElfClass::Elf64, ElfMachine::X86_64);
    elf.add_section(
        ".comment",
        SectionType::ProgBits,
        SectionFlags::empty(),
        format!("{text}\0").into_bytes(),
    );
    elf.add_section(
        ".note.pewter",
        SectionType::Note,
        SectionFlags::empty(),
        b"pewter".to_vec(),
    );

    std::fs::write(output, elf.write_file()?)?;
    // sections[0] is the mandatory SHT_NULL entry.
    println!("wrote {output}: {} sections", elf.sections.len() - 1);
    Ok(())
}
