pewter
=======

<!-- [![Actions][actions-badge]][actions-url] -->

[![github-badge]][github-link]
[![crates-pewter-badge]][crates-pewter]
[![docs][docs-pewter-badge]][docs-pewter]
![License][license-badge]

[license-badge]:https://img.shields.io/crates/l/pewter.svg?style=for-the-badge
[github-badge]: https://img.shields.io/badge/github-pigeonhands/pewter-8da0cb?style=for-the-badge&labelColor=555555&logo=github
[github-link]: https://github.com/pigeonhands/pewter
[actions-badge]: https://img.shields.io/github/actions/workflow/status/pigeonhands/pewter/ci.yml?branch=master&style=for-the-badge
[actions-url]: https://github.com/pigeonhands/pewter/actions
[crates-pewter-badge]: https://img.shields.io/crates/v/pewter.svg?style=for-the-badge&color=fc8d62&logo=rust
[crates-pewter]: https://crates.io/crates/pewter
[docs-pewter-badge]: https://img.shields.io/badge/docs.rs-pewter-66c2a5?style=for-the-badge&labelColor=555555&logo=docs.rs
[docs-pewter]: https://docs.rs/pewter


-----
A library for reading, editing and writing **PE** (`.exe`/`.dll`) and **ELF** (`.so`/executables) files.
`no_std` compatible (with `alloc`).

|                        | PE                                     | ELF                                               |
|------------------------|----------------------------------------|---------------------------------------------------|
| **Read**               | `PEFile`                               | `ElfFile`                                         |
| **Edit an existing file** | `PEImageDef`                        | `ElfImage`                                        |
| **Build from scratch** | `PEImageDef::new_dll`                  | `ElfImageDef::new_shared`, `ElfImageDef::dynamic_proxy` |
| **Forwarding proxy**   | `AnyImage::forwarding_proxy`           | `AnyImage::forwarding_proxy`                      |

`AnyImage` wraps both formats behind one API for code that shouldn't care which it has.

The PE documentation is taken directly from [Microsoft's pe-format documentation](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).

## Quick start: any format

`AnyImage` gives the same **load → edit → write** flow for a PE or an ELF: `add_section` appends a
section, `write_at_vaddr` patches bytes at a virtual address, and `write_file` serialises the result.

```rust
use pewter::image::{AnyImage, SectionPermissions};

let data = std::fs::read("app.bin")?;
let mut image = AnyImage::load(&data)?;

// The same code works for a .exe/.dll or an .so:
let code = [0xC3]; // ret
let vaddr = image.add_section(".payload", &code, SectionPermissions::ReadExecute)?;
image.write_at_vaddr(0x1000, &[0x90, 0x90])?;

std::fs::write("app.patched.bin", image.write_file()?)?;
```

`add_section` maps `SectionPermissions` to PE section characteristics or ELF `ALLOC` flags and
returns the new section's virtual address. For anything format-specific, `as_pe_mut().file_mut()`
gives the full `PEImageDef` and `as_elf_mut()` gives the `ElfImage`. To read, `AnyImage` implements
`LoadedImage`: `exports()`, `machine()`, and pointer/string reads at virtual addresses.

Runnable: `simple` (print a summary of any file), `patch_image` (add a section to any file).

## PE

### Reading

```rust
use pewter::PEFile;

let data = std::fs::read("app.dll")?;
let pe = PEFile::parse(&data)?;

if let Some(exports) = pe.read_export_table()? {
    println!("{} exports {} names", exports.dll_name, exports.export_name_table.len());
}
let is_dotnet = pe.read_clr_runtime_header()?.is_some();
```

`PEFile::parse` reads the DOS, COFF and optional headers and the section table. The data directories
are read on demand: `read_export_table` (`.edata`), `read_import_table` (`.idata`),
`read_resource_directory` (`.rsrc`), `read_exeption_table` (`.pdata`), `read_certificate_table`,
`read_base_relocation_table`, `read_clr_runtime_header` (.NET) and `read_tls_directory`.
(`parse_minimal`, `parse_with_options` and `Options` are deprecated: they are identical to `parse`.)

### Editing an existing file

`PEImageDef` is an owned, editable copy of an image. Writing an unmodified image produces the
original bytes; the DOS stub, COFF fields, section order and overlay data are kept.

```rust
use pewter::pe::{definition::PEImageDef, sections::SectionFlags};

let data = std::fs::read("app.exe")?;
let mut image = PEImageDef::parse(&data)?;

let rva = image
    .new_section(".extra", SectionFlags::CNT_INITIALIZED_DATA | SectionFlags::MEM_READ)
    .add_data(b"hello");
image.write_at_rva(rva as u32, b"HELLO")?;

std::fs::write("app.patched.exe", image.write_file()?)?;
```

`write_file` recalculates the header sizes, section offsets and checksum. Images with a section
alignment below the page size (e.g. crossgen output) keep their file offsets congruent to their
RVAs so they can still be mapped directly.

Runnable: `pe_add_section`.

### Building from scratch

`PEImageDef::new_dll` starts an empty DLL. Add code with `new_section`, then export it with
`add_export_table` and import from other DLLs with `add_import_table`. Each adds a new
`.edata`/`.idata` section and points the matching data directory at it.

```rust
use pewter::pe::{
    coff::ImageFileMachine,
    definition::PEImageDef,
    sections::{edata::ExportDef, SectionFlags},
};

let mut dll = PEImageDef::new_dll(ImageFileMachine::Amd64);

let answer = dll
    .new_section(".text", SectionFlags::CNT_CODE | SectionFlags::MEM_EXECUTE | SectionFlags::MEM_READ)
    .add_data(&[0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3]) as u32; // mov eax, 42; ret

dll.add_export_table("answer.dll", 1, &[ExportDef::rva("answer", answer)])?;
dll.add_import_table(&[("kernel32.dll", &["ExitProcess"])])?;

std::fs::write("answer.dll", dll.write_file()?)?;
```

Runnable: `pe_new_dll`.

## ELF

32 and 64 bit ELF files of either byte order are supported.

### Reading

`ElfFile` reads the header, program headers (segments), sections, symbols from `.symtab` and
`.dynsym`, and relocations.

```rust
use pewter::elf::ElfFile;

let data = std::fs::read("libfoo.so")?;
let elf = ElfFile::parse(&data)?;

let init = elf.find_symbol("foo_init")?.expect("exported");
let code = elf.data_at_vaddr(init.value);

// Pointers in position independent code are filled in by relocations at load time.
let pointers = elf.relocated_pointers()?;
let target = elf.read_pointer(0x1234, &pointers);
```

Virtual addresses are mapped to file offsets through the `PT_LOAD` segments
(`vaddr_to_offset` / `offset_to_vaddr`).

### Editing an existing file

`ElfImage` edits an existing ELF while keeping it loadable:

```rust
use pewter::elf::{ElfImage, SectionFlags, SectionType};
use pewter::image::SectionPermissions;

let data = std::fs::read("libfoo.so")?;
let mut elf = ElfImage::parse(&data)?;

// Make the loader also load libpayload.so (like `patchelf --add-needed`).
elf.add_needed("libpayload.so")?;

// A loadable code section: gets its own virtual address and PT_LOAD.
let code = [0xC3]; // ret
let vaddr = elf.add_section(".payload", &code, SectionPermissions::ReadExecute)?;

// A non-loaded section (metadata, notes, embedded data).
elf.add_raw_section(".note.pewter", SectionType::Note, SectionFlags::empty(), b"hello".to_vec())?;

std::fs::write("libfoo.patched.so", elf.write_file()?)?;
```

Edits are appended after the original content, so the original segments never move. A loadable
section gets a new `PT_LOAD` (the program-header table is relocated to make room). `add_needed`
grows `.dynstr`, repoints `DT_STRTAB`, and turns a spare `DT_NULL` slot in `.dynamic` into the new
`DT_NEEDED`. `write_at_vaddr` patches existing bytes in place.

Not implemented yet: resizing or moving *existing* sections, symbol versioning (`.gnu.version*`),
relocating an exactly-sized `.dynamic` (`add_needed` needs a spare slot), and `.dynsym` re-export
thunks.

Runnable: `elf_add_section`, `elf_add_needed`.

### Building from scratch

`ElfImageDef::new_shared` starts an empty shared object (`ET_DYN`). `write_file` lays out the
section file offsets, generates `.shstrtab`, and writes the header, section data and section-header
table.

```rust
use pewter::elf::{ElfClass, ElfImageDef, ElfMachine, SectionFlags, SectionType};

let mut elf = ElfImageDef::new_shared(ElfClass::Elf64, ElfMachine::X86_64);
elf.add_section(".comment", SectionType::ProgBits, SectionFlags::empty(), b"built by pewter\0".to_vec());

std::fs::write("libnew.so", elf.write_file()?)?;
```

This builds a section container with no segments, so it doesn't load. For a loadable shared object,
`ElfImageDef::dynamic_proxy` builds a minimal `.so` with a soname and one `DT_NEEDED` per
dependency, so the loader loads them all when it loads this one:

```rust
use pewter::elf::{ElfClass, ElfImageDef, ElfMachine};

let proxy = ElfImageDef::dynamic_proxy(
    ElfClass::Elf64,
    ElfMachine::X86_64,
    "libfoo.so.1",                               // the proxy's own soname
    &["libfoo_orig.so.1", "libpayload.so"],      // DT_NEEDED: renamed real lib + payload
)?;
std::fs::write("libfoo.so.1", proxy)?;
```

Runnable: `elf_new`, `elf_proxy`.

## Forwarding proxies

`AnyImage::forwarding_proxy` generates a forwarding **proxy** in one call. The proxy forwards the
real library's exports to a renamed copy and makes the loader load a payload (e.g. an injector), so
the payload's init runs when the program loads the proxy in place of the real library.

```rust
use pewter::image::{AnyImage, ProxyConfig};

let real = std::fs::read("dxgi.dll")?;       // rename this to dxgi_orig.dll next to the game
let proxy = AnyImage::load(&real)?.forwarding_proxy(&ProxyConfig {
    module_name: "dxgi.dll",
    forward_to: "dxgi_orig",                 // forwarders point at the renamed real library
    payload: "payload.dll",                  // the loader loads this too
    payload_symbol: "init",
    reexport: true,                          // ELF: re-export the real symbols
})?;
std::fs::write("dxgi.dll", proxy)?;
```

A PE proxy forwards every export and imports the payload. An ELF proxy is a `DT_NEEDED` shared
object: ELF symbol scope is flat, so a program linked against it finds the real library's symbols
through the dependency, with no per-symbol thunks.

To replace some exports with your own code instead of forwarding them all, build the export list
yourself with `edata::forward_exports` and pass it to `add_export_table`.

Runnable: `forward_exports`, `hook_export` (forward everything except one export, which is replaced
by local code).

## Examples

Run with `cargo run --example <name> -- <args>`. Each file's doc comment has its usage and a command
to verify the output.

| Format | Example           | What it does                                                         |
|--------|-------------------|----------------------------------------------------------------------|
| Any    | `simple`          | Print a summary of a PE or ELF file: format, machine, exports.       |
| Any    | `patch_image`     | Add a section to a PE or ELF with `AnyImage`.                        |
| Any    | `forward_exports` | Build a proxy DLL that forwards every export of a DLL or `.so`.      |
| Any    | `hook_export`     | Like `forward_exports`, but replace one export with local code.      |
| PE     | `pe_add_section`  | Add a section to an existing PE and patch it by RVA.                 |
| PE     | `pe_new_dll`      | Build a DLL from scratch with an export and an import.               |
| ELF    | `elf_add_section` | Add a section (loadable with `--alloc`, else not loaded) to an ELF.  |
| ELF    | `elf_add_needed`  | Add a `DT_NEEDED` dependency to an existing ELF.                     |
| ELF    | `elf_new`         | Build an ELF shared object from scratch.                             |
| ELF    | `elf_proxy`       | Build a minimal, loadable `DT_NEEDED` proxy `.so`.                   |

## Features

| Feature   | Default | Description                                                              |
|-----------|---------|--------------------------------------------------------------------------|
| `std`     | yes     | Use `std`; without it the crate is `no_std` + `alloc`.                   |
| `fast-rw` | yes     | Faster primitive reads/writes.                                           |
| `reflect` | no      | Compile-time reflection of the public types via [`facet`](https://docs.rs/facet) (`pewter::reflect::roots`). |

## Tests

The tests use files already on the machine and skip what isn't there: the installed .NET
framework DLLs for PE (or `PEWTER_TEST_PE`), the system `libc` for ELF, and `PEWTER_TEST_ELF`
for an Il2Cpp `GameAssembly.so`.
