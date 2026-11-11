// SPDX-License-Identifier: MIT OR Apache-2.0

//! Node-API addon for `@3leaps/fsprims`.
//!
//! A smoke surface only while the binding is planned: it proves the addon
//! builds and links the Rust tree. Operations are added once the Rust
//! backends land.

use fsprims_core::Profile;
use napi_derive::napi;

/// The stable identifiers of every v0 policy profile.
#[napi]
pub fn profile_ids() -> Vec<String> {
    Profile::ALL.iter().map(|p| p.id().to_owned()).collect()
}
