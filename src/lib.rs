#![no_std]
#![allow(clippy::useless_asref)]

#[cfg(feature = "std")]
mod alloc_containers {
    pub extern crate std;
    pub use std::{boxed, error, format, string, vec};
}
#[cfg(not(feature = "std"))]
mod alloc_containers {
    extern crate alloc;
    pub use alloc::{boxed, format, string, vec};
}

pub(crate) use alloc_containers::*;

/// The discriminant of a `#[repr($ty)]` enum with an `Other($ty)` fallback variant.
#[macro_export]
#[doc(hidden)]
macro_rules! open_enum_value {
    ($value:expr, $ty:ty) => {
        match *$value {
            Self::Other(v) => v,
            // SAFETY: primitive representation enums start with their discriminant.
            ref known => unsafe { *(known as *const Self).cast::<$ty>() },
        }
    };
}

pub mod containers;
pub mod elf;
pub mod error;
pub mod image;
pub mod io;
pub mod pe;
#[cfg(feature = "reflect")]
pub mod reflect;

#[allow(deprecated)]
pub use pe::options::Options;
pub use pe::PEFile;
