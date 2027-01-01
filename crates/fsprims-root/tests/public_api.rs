// SPDX-License-Identifier: MIT OR Apache-2.0

//! Check that the root crate exposes the same core types to downstream users.

use fsprims_core::{Lookup, ObjectId, Profile, Result, Stat};
use fsprims_root::{BoundedReader, HeldFile, OpenedRegular, Root};
use std::io::Read;

#[test]
fn streaming_consumer() {
    fn send_sync<T: Send + Sync>() {}
    fn reader<T: Read>() {}
    send_sync::<Root>();
    send_sync::<HeldFile>();
    reader::<BoundedReader<&std::fs::File>>();
    let _: fn(&Root, Profile, &str) -> Result<OpenedRegular> = Root::open_regular;
    let _: fn(&Root, Profile, &str) -> Result<Lookup> = Root::lookup;
    let _: fn(&HeldFile) -> Result<Stat> = HeldFile::stat;
    let _: fn(&HeldFile) -> Option<ObjectId> = HeldFile::parent_identity;
    let _: fsprims_root::Profile = Profile::NoLinks;
    let _: fsprims_root::Result<()> = Result::Ok(());
}
