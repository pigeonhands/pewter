//! Add a `DT_NEEDED` dependency to an existing ELF, so the loader auto-loads it
//! when the library (or program) is loaded — like `patchelf --add-needed`.
//!
//! ```text
//! cargo run --example elf_add_needed -- <input.so> <output.so> <soname>
//! ```
//!
//! `.dynstr` is grown with the new name and `.dynamic` is patched in place (a
//! spare `DT_NULL` slot becomes the new `DT_NEEDED`); the original segments stay
//! put. Verify:
//!
//! ```text
//! readelf -d output.so | grep NEEDED
//! ldd output.so            # the new dependency is listed and resolved
//! ```

use std::{env, error::Error};

use pewter::image::AnyImage;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [input, output, soname] = args.as_slice() else {
        return Err("usage: elf_add_needed <input.so> <output.so> <soname>".into());
    };

    let data = std::fs::read(input)?;
    let mut image = AnyImage::load(&data)?;
    image
        .as_elf_mut()
        .ok_or("input is not an ELF")?
        .add_needed(soname)?;
    std::fs::write(output, image.write_file()?)?;

    println!("wrote {output}: added DT_NEEDED {soname} to {input}");
    Ok(())
}
