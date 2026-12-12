//! The data model behind the upki mirror landing page.
//!
//! Everything in this crate is ordinary Rust that is tested natively. The page reaches it
//! through [`Session::call`], which `abi.rs` exposes to WebAssembly: an operation name, a JSON
//! parameter document and an optional binary blob go in, and a JSON document comes out. The
//! JavaScript side only fetches bytes and renders what comes back.
//!
//! The `upki-web-extra` tool links the same code, to write the [`IssuerNames`] the page reads.

#[cfg(target_arch = "wasm32")]
mod abi;
mod check;
mod error;
mod head;
mod inspect;
mod intermediates;
mod issuers;
mod logs;
mod manifest;
mod overview;
mod session;
mod types;

pub use error::Error;
pub use intermediates::IntermediateCatalog;
pub use issuers::{IssuerNames, IssuerSet};
pub use session::Session;
