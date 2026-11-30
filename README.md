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
A library for reading and writing PE and ELF files: parse them, edit an existing image (add sections,
patch bytes, add imports/exports or `DT_NEEDED` dependencies), and generate forwarding proxies.
`no_std` compatible (with `alloc`).

The documentation for this code is directly from [Microsofts pe-format documentation](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).
## Writing

`PEImageDef` is an owned, editable copy of an image. Writing an unmodified image produces the
original bytes. The DOS stub, COFF fields, section order and overlay data are kept.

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

Both PE and ELF are editable, and `AnyImage` exposes the same **load → edit → write** flow without
caring which it is: `add_section` appends a section, `write_at_vaddr` patches bytes at a virtual
address, `write_file` serialises the result, and `as_pe_mut`/`as_elf_mut` reach the format-specific
image for finer control.

```rust
use pewter::image::{AnyImage, SectionPermissions};

let data = std::fs::read("app.bin")?;
let mut image = AnyImage::load(&data)?;

// Format-agnostic edits — same code for a .exe/.dll or an .so:
let code = [0xC3]; // ret
let vaddr = image.add_section(".payload", &code, SectionPermissions::ReadExecute)?;
image.write_at_vaddr(0x1000, &[0x90, 0x90])?;

std::fs::write("app.patched.bin", image.write_file()?)?;
```

`add_section` maps `SectionPermissions` to PE section characteristics or ELF `ALLOC` flags and returns
the new section's virtual address. For finer control, `as_pe_mut().file_mut()` gives the full
`PEImageDef`, and `as_elf_mut().add_raw_section(...)` takes an explicit ELF `SectionType`/flags (e.g.
a non-`ALLOC` note).

Under the hood PE re-serialises edits (recomputing headers and checksum), while ELF appends new
content after the original — adding a `PT_LOAD` (by relocating the program-header table) for a
loadable section — so the original segments never move and the file still loads. Resizing an
*existing* ELF section in place isn't supported; build fresh ELF output with `ElfImageDef` for that.

`AnyImage::forwarding_proxy` generates a forwarding **proxy** in one call: it forwards the real
library's exports to a renamed copy and makes the loader auto-load a payload (e.g. an injector), so
the payload's init runs when the program loads the proxy in place of the real library.

```rust
use pewter::image::{AnyImage, ProxyConfig};

let real = std::fs::read("dxgi.dll")?;       // rename this to dxgi_orig.dll next to the game
let proxy = AnyImage::load(&real)?.forwarding_proxy(&ProxyConfig {
    module_name: "dxgi.dll",
    forward_to: "dxgi_orig",                 // forwarders point at the renamed real library
    payload: "payload.dll",                  // the loader auto-loads this
    payload_symbol: "init",
    reexport: true,                          // ELF: re-export the real symbols
})?;
std::fs::write("dxgi.dll", proxy)?;
```

It builds on `edata::forward_all_exports` + `add_export_table` and `add_import_table`, which add a
new `.edata`/`.idata` section and point the matching data directory at it (use them directly to
replace some exports with local code — see the `forward_exports`/`hook_export` examples). PE and
ELF are both supported: a PE proxy forwards the exports and imports the payload, while an ELF proxy
is a `DT_NEEDED` shared object (ELF symbol scope is flat, so a program linked against it resolves
the real library's symbols transitively — no per-symbol thunks).

## ELF

`pewter::elf` reads 32 and 64 bit ELF files of either byte order: the header, program headers
(segments), sections, symbols from `.symtab` and `.dynsym`, and relocations.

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

`ElfImageDef` writes ELF shared objects. `new_shared` + `add_section` build a fresh `ET_DYN`, and
`write_file` lays out the section file offsets, synthesises `.shstrtab`, and emits the header,
section data and section-header table (`ElfHeader`/`ProgramHeader`/`SectionHeader` gained `write`
beside `read`, via a class/endian-aware `ElfWriter`). `ElfImageDef::dynamic_proxy` builds a minimal,
loadable `DT_NEEDED` proxy — a soname plus a dependency per `needed` — in one pass:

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

An *existing* ELF can be edited through `ElfImage`: patch bytes at a vaddr, `add_section` to append a
section (relocating the program-header table for a loadable one), or `add_needed` to add a
`DT_NEEDED` dependency in place (like `patchelf --add-needed` — it grows `.dynstr` and repoints
`DT_STRTAB`, using a spare `.dynamic` slot for the entry). See the `AnyImage` editing section above.
Rewriting an arbitrary ELF's existing layout, symbol versioning (`.gnu.version*`), `.dynamic`
relocation (for an unpadded `.dynamic`), and `.dynsym` re-export thunks aren't implemented yet.

## PE sections

`PEFile` reads the data directories on demand: `read_export_table` (`.edata`), `read_import_table`
(`.idata`), `read_resource_directory` (`.rsrc`), `read_exeption_table` (`.pdata`),
`read_certificate_table`, `read_base_relocation_table`, `read_clr_runtime_header` (.NET) and
`read_tls_directory`. (`parse_minimal`, `parse_with_options` and `Options` are deprecated: they
are identical to `parse`, since nothing is parsed up front.)

`PEImageDef` can also write export and import tables (`add_export_table`, `add_import_table`).

## Features

| Feature   | Default | Description                                                              |
|-----------|---------|--------------------------------------------------------------------------|
| `std`     | yes     | Use `std`; without it the crate is `no_std` + `alloc`.                   |
| `fast-rw` | yes     | Faster primitive reads/writes.                                           |
| `reflect` | no      | Compile-time reflection of the public types via [`facet`](https://docs.rs/facet) (`pewter::reflect::roots`). |

## Examples

| Example                           | What it does                                                         |
|-----------------------------------|----------------------------------------------------------------------|
| `simple`                          | Parse and print a PE file (the example's own executable).            |
| `add_section`                     | Add a section to a PE and point a data directory at it.              |
| `patch_image`                     | Add a section to a PE *or* ELF with the format-agnostic `AnyImage`.  |
| `forward_exports`                 | Build a proxy DLL forwarding every export of a DLL or `.so`.         |
| `hook_export`                     | Like `forward_exports`, but replace one export with local code.      |
| `elf_proxy`                       | Build a minimal `DT_NEEDED` ELF proxy shared object.                 |
| `elf_add_section`                 | Add a (loadable or non-`ALLOC`) section to an existing ELF.          |
| `elf_add_needed`                  | Add a `DT_NEEDED` dependency to an existing ELF.                     |

Each example's usage is in the doc comment at the top of its file, e.g.
`cargo run --example patch_image -- libfoo.so libfoo.patched.so .note "hello"`.

## Tests

The tests use files already on the machine and skip what isn't there: the installed .NET
framework DLLs for PE (or `PEWTER_TEST_PE`), the system `libc` for ELF, and `PEWTER_TEST_ELF`
for an Il2Cpp `GameAssembly.so`.
