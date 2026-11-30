//! Builds a 64-bit DLL from scratch: one code section holding a function that
//! returns 42, exported as `answer`, plus an import from `kernel32.dll`.
//!
//! ```text
//! cargo run --example pe_new_dll -- <output.dll>
//! ```
//!
//! Verify:
//!
//! ```text
//! objdump -p output.dll | grep -A3 -E "Export Address|DLL Name"
//! ```

use std::{env, error::Error};

use pewter::pe::{
    coff::ImageFileMachine,
    definition::PEImageDef,
    sections::{edata::ExportDef, SectionFlags},
};

fn main() -> Result<(), Box<dyn Error>> {
    let output = env::args().nth(1).ok_or("usage: pe_new_dll <output.dll>")?;

    let mut dll = PEImageDef::new_dll(ImageFileMachine::Amd64);

    // mov eax, 42; ret
    let answer_rva = dll
        .new_section(
            ".text",
            SectionFlags::CNT_CODE | SectionFlags::MEM_EXECUTE | SectionFlags::MEM_READ,
        )
        .add_data(&[0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3]) as u32;

    dll.add_export_table("answer.dll", 1, &[ExportDef::rva("answer", answer_rva)])?;
    dll.add_import_table(&[("kernel32.dll", &["ExitProcess"])])?;

    std::fs::write(&output, dll.write_file()?)?;
    println!("wrote {output}: exports answer (RVA {answer_rva:#x}), imports kernel32!ExitProcess");
    Ok(())
}
