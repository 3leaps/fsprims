// SPDX-License-Identifier: MIT OR Apache-2.0

//! Node-API addon for `@3leaps/fsprims`.
//!
//! Exposes the `filesystem-access/v0` operations (`open_root`, `open_read`,
//! `create_exclusive`, `read_dir`, `stat`, `same_object`) and lexical name
//! validators over `fsprims-core` and `fsprims-root`.

#![deny(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};

use fsprims_root::{
    admitted_components, same_object_with, validate_observed_entry_name, AdversaryLevel,
    CreateOptions, Error, ErrorKind, HeldFile, ObjectId, Profile, ReadDirOptions, ReadOptions,
    RequestCapabilities, Root, RootOptions, Walk, WalkOptions, DEFAULT_MAX_SYMLINK_HOPS,
    MAX_READ_BYTES, MAX_READ_DIR_ENTRIES, SUPPORTED_PROFILES,
};
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

static NEXT_HANDLE_ID: AtomicU32 = AtomicU32::new(1);

fn root_table() -> &'static Mutex<BTreeMap<u32, Root>> {
    static TABLE: OnceLock<Mutex<BTreeMap<u32, Root>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn file_table() -> &'static Mutex<BTreeMap<u32, HeldFile>> {
    static TABLE: OnceLock<Mutex<BTreeMap<u32, HeldFile>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn alloc_handle_id() -> u32 {
    NEXT_HANDLE_ID.fetch_add(1, Ordering::Relaxed)
}

/// Structured, path-free error returned across the Node-API boundary.
#[napi(object)]
#[derive(Debug, Clone)]
pub struct NativeError {
    pub category: String,
    pub reason: Option<String>,
    pub detail: String,
    /// The detected filesystem type, for a filesystem-type refusal.
    pub filesystem: Option<String>,
    /// For a refused walk: the observed in-root path where it failed.
    pub observed_path: Option<Vec<String>>,
}

impl NativeError {
    fn from_core(err: &Error) -> Self {
        Self {
            category: err.kind().category_id().to_owned(),
            reason: err.reason().map(|r| r.reason_id().to_owned()),
            detail: err.detail().to_owned(),
            filesystem: err.filesystem().map(str::to_owned),
            observed_path: err.observed_path().map(<[String]>::to_vec),
        }
    }

    fn io(detail: &'static str) -> Self {
        Self::from_core(&Error::new(ErrorKind::Io, detail))
    }

    fn invalid_name(detail: &'static str) -> Self {
        Self::from_core(&Error::new(ErrorKind::InvalidName, detail))
    }
}

/// Raw platform object identity (`F6`).
#[napi(object)]
#[derive(Debug, Clone)]
pub struct NativeObjectId {
    pub kind: String,
    pub device: Option<String>,
    pub inode: Option<String>,
    pub volume_serial: Option<String>,
    pub file_id_128: Option<String>,
}

impl NativeObjectId {
    fn from_core(id: &ObjectId) -> Self {
        match id {
            ObjectId::Unix { device, inode } => Self {
                kind: "unix".to_owned(),
                device: Some(device.to_string()),
                inode: Some(inode.to_string()),
                volume_serial: None,
                file_id_128: None,
            },
            ObjectId::Windows {
                volume_serial,
                file_id_128,
            } => {
                let mut hex = String::with_capacity(32);
                for b in file_id_128 {
                    use std::fmt::Write as _;
                    let _ = write!(&mut hex, "{b:02x}");
                }
                Self {
                    kind: "windows".to_owned(),
                    device: None,
                    inode: None,
                    volume_serial: Some(format!("{volume_serial:08x}")),
                    file_id_128: Some(hex),
                }
            }
            _ => Self {
                kind: "unknown".to_owned(),
                device: None,
                inode: None,
                volume_serial: None,
                file_id_128: None,
            },
        }
    }

    fn to_core(&self) -> Option<ObjectId> {
        match self.kind.as_str() {
            "unix" => {
                let device = self.device.as_deref()?.parse::<u64>().ok()?;
                let inode = self.inode.as_deref()?.parse::<u64>().ok()?;
                Some(ObjectId::Unix { device, inode })
            }
            "windows" => {
                let vs_str = self.volume_serial.as_deref()?;
                let volume_serial = u64::from_str_radix(vs_str, 16)
                    .or_else(|_| vs_str.parse::<u64>())
                    .ok()?;
                let fid_str = self.file_id_128.as_deref()?;
                if fid_str.len() != 32 {
                    return None;
                }
                let mut file_id_128 = [0u8; 16];
                for (i, slot) in file_id_128.iter_mut().enumerate() {
                    *slot = u8::from_str_radix(&fid_str[i * 2..i * 2 + 2], 16).ok()?;
                }
                Some(ObjectId::Windows {
                    volume_serial,
                    file_id_128,
                })
            }
            _ => None,
        }
    }
}

/// Requested capability flags (`F7`).
#[napi(object)]
#[derive(Debug, Clone, Default)]
pub struct NativeCapabilities {
    pub no_xdev: Option<bool>,
    pub adversary: Option<String>,
}

fn parse_capabilities(
    raw: Option<NativeCapabilities>,
) -> std::result::Result<RequestCapabilities, NativeError> {
    let Some(c) = raw else {
        return Ok(RequestCapabilities::default());
    };
    let no_xdev = c.no_xdev.unwrap_or(false);
    let adversary = match c.adversary.as_deref() {
        None | Some("stable_tree") => AdversaryLevel::StableTree,
        Some("concurrent_rename_resistant") => AdversaryLevel::ConcurrentRenameResistant,
        Some(_) => return Err(NativeError::invalid_name("invalid adversary level")),
    };
    Ok(RequestCapabilities { no_xdev, adversary })
}

/// Parse `max_bytes` from a JS number: an integer in `0..=2^53-1`, else
/// `invalid_name`. Never clamps or truncates.
fn parse_max_bytes(raw: Option<f64>) -> std::result::Result<u64, NativeError> {
    match raw {
        None => Ok(MAX_READ_BYTES),
        Some(n) => js_safe_integer(n).ok_or_else(|| {
            NativeError::invalid_name("max_bytes must be an integer between 0 and 9007199254740991")
        }),
    }
}

/// Parse `max_symlink_hops` from a JS number: an integer in `1..=40`, else
/// `invalid_name`. Never truncates or wraps.
#[allow(clippy::cast_possible_truncation)]
fn parse_max_symlink_hops(raw: Option<f64>) -> std::result::Result<u8, NativeError> {
    match raw {
        None => Ok(DEFAULT_MAX_SYMLINK_HOPS),
        Some(n) => match js_safe_integer(n) {
            Some(h) if (1..=40).contains(&h) => Ok(h as u8),
            _ => Err(NativeError::invalid_name("invalid max_symlink_hops")),
        },
    }
}

/// Parse `max_entries` from a JS number: an exact non-negative safe integer,
/// else `invalid_name`; the operation then applies its own upper bound.
fn parse_max_entries(raw: Option<f64>) -> std::result::Result<usize, NativeError> {
    match raw {
        None => Ok(MAX_READ_DIR_ENTRIES),
        Some(n) => js_safe_integer(n)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or_else(|| NativeError::invalid_name("invalid max_entries")),
    }
}

/// An exact integer in `0..=2^53-1` (`Number.MAX_SAFE_INTEGER`), else `None`.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn js_safe_integer(n: f64) -> Option<u64> {
    // `MAX_READ_BYTES` is 2^53-1, exactly representable as f64.
    #[allow(clippy::cast_precision_loss)]
    let max = MAX_READ_BYTES as f64;
    (n.is_finite() && n >= 0.0 && n.fract() == 0.0 && n <= max).then_some(n as u64)
}

/// A lifetime generation from JS. A value that is not a safe integer cannot
/// name an issued generation, so it maps to `0`, which is never issued
/// (generations start at 1) and is refused as stale (`io_error`).
fn generation_from_js(n: f64) -> u64 {
    js_safe_integer(n).unwrap_or(0)
}

/// A lifetime generation for JS, exact up to 2^53-1.
#[allow(clippy::cast_precision_loss)]
fn generation_to_js(generation: u64) -> Option<f64> {
    (generation <= MAX_READ_BYTES).then_some(generation as f64)
}

fn parse_profile(id: &str) -> std::result::Result<Profile, NativeError> {
    Profile::from_id(id).ok_or_else(|| NativeError::invalid_name("unknown profile identifier"))
}

/// Options for `open_root_native`.
#[napi(object)]
#[derive(Debug, Clone, Default)]
pub struct NativeRootOptions {
    pub capabilities: Option<NativeCapabilities>,
    pub expected_identity: Option<NativeObjectId>,
}

/// Options for `open_read_native`.
#[napi(object)]
#[derive(Debug, Clone, Default)]
pub struct NativeReadOptions {
    pub max_bytes: Option<f64>,
    pub max_symlink_hops: Option<f64>,
    pub capabilities: Option<NativeCapabilities>,
}

/// Options for `create_exclusive_native`.
#[napi(object)]
#[derive(Debug, Clone, Default)]
pub struct NativeCreateOptions {
    pub max_symlink_hops: Option<f64>,
    pub capabilities: Option<NativeCapabilities>,
}

/// Options for `read_dir_native`.
#[napi(object)]
#[derive(Debug, Clone, Default)]
pub struct NativeReadDirOptions {
    pub max_entries: Option<f64>,
    pub max_symlink_hops: Option<f64>,
    pub capabilities: Option<NativeCapabilities>,
}

/// One directory entry returned by `read_dir_native`.
#[napi(object)]
#[derive(Debug, Clone)]
pub struct NativeDirEntry {
    pub name: String,
    pub kind: String,
}

/// Options for `walk_native`. Both bounds are mandatory.
#[napi(object)]
#[derive(Debug, Clone)]
pub struct NativeWalkOptions {
    pub max_entries: f64,
    pub max_depth: f64,
    pub max_symlink_hops: Option<f64>,
    pub capabilities: Option<NativeCapabilities>,
}

/// One entry returned by `walk_native`.
#[napi(object)]
#[derive(Debug, Clone)]
pub struct NativeWalkEntry {
    pub observed_path: Vec<String>,
    pub kind: String,
    pub depth: u32,
    pub descent: String,
}

/// Outcome of `walk_native`.
#[napi(object)]
pub struct WalkOutcome {
    pub ok: bool,
    pub resolved_path: Option<Vec<String>>,
    pub entries: Option<Vec<NativeWalkEntry>>,
    pub depth_pruned: Option<bool>,
    pub error: Option<NativeError>,
}

/// Outcome of `admitted_components_native`.
#[napi(object)]
pub struct AdmittedComponentsOutcome {
    pub ok: bool,
    pub components: Option<Vec<String>>,
    pub error: Option<NativeError>,
}

/// Outcome of `validate_observed_entry_name_native`.
#[napi(object)]
pub struct SimpleOutcome {
    pub ok: bool,
    pub error: Option<NativeError>,
}

/// Outcome of `open_root_native`.
#[napi(object)]
pub struct OpenRootOutcome {
    pub ok: bool,
    pub handle_id: Option<u32>,
    pub lifetime_generation: Option<f64>,
    pub identity: Option<NativeObjectId>,
    /// Why `identity` is absent on success: identity is refused on this
    /// filesystem type.
    pub identity_error: Option<NativeError>,
    pub error: Option<NativeError>,
}

/// Outcome of `open_read_native`.
#[napi(object)]
pub struct OpenReadOutcome {
    pub ok: bool,
    pub data: Option<Buffer>,
    pub byte_length: Option<f64>,
    pub handle_id: Option<u32>,
    pub lifetime_generation: Option<f64>,
    pub identity: Option<NativeObjectId>,
    /// Why `identity` is absent on success: identity is refused on this
    /// filesystem type.
    pub identity_error: Option<NativeError>,
    pub error: Option<NativeError>,
}

/// Outcome of `create_exclusive_native`.
#[napi(object)]
pub struct CreateExclusiveOutcome {
    pub ok: bool,
    pub handle_id: Option<u32>,
    pub lifetime_generation: Option<f64>,
    pub identity: Option<NativeObjectId>,
    /// Why `identity` is absent on success: identity is refused on this
    /// filesystem type.
    pub identity_error: Option<NativeError>,
    pub error: Option<NativeError>,
}

/// Outcome of `read_dir_native`.
#[napi(object)]
pub struct ReadDirOutcome {
    pub ok: bool,
    pub entries: Option<Vec<NativeDirEntry>>,
    pub error: Option<NativeError>,
}

/// Outcome of `stat_root_native` and `stat_file_native`.
#[napi(object)]
pub struct StatOutcome {
    pub ok: bool,
    pub kind: Option<String>,
    pub identity: Option<NativeObjectId>,
    pub size: Option<f64>,
    pub error: Option<NativeError>,
}

/// Outcome of `same_object_native`.
#[napi(object)]
pub struct SameObjectOutcome {
    pub ok: bool,
    pub same_object: Option<bool>,
    pub error: Option<NativeError>,
}

/// The stable identifiers of every v0 policy profile.
#[napi]
pub fn profile_ids() -> Vec<String> {
    Profile::ALL.iter().map(|p| p.id().to_owned()).collect()
}

/// The identifiers of the profiles this release enforces.
///
/// A request under any other v0 profile is refused with
/// `unsupported_capability` after name validation and before acting.
#[napi]
pub fn supported_profile_ids() -> Vec<String> {
    SUPPORTED_PROFILES
        .iter()
        .map(|p| p.id().to_owned())
        .collect()
}

/// Validate and split a relative path or symlink target into physical components (`F1`/`F3`).
#[napi]
pub fn admitted_components_native(
    value: String,
    profile: String,
    link_target: bool,
) -> AdmittedComponentsOutcome {
    let prof = match parse_profile(&profile) {
        Ok(p) => p,
        Err(e) => {
            return AdmittedComponentsOutcome {
                ok: false,
                components: None,
                error: Some(e),
            }
        }
    };
    match admitted_components(&value, prof, link_target) {
        Ok(parts) => AdmittedComponentsOutcome {
            ok: true,
            components: Some(parts.into_iter().map(str::to_owned).collect()),
            error: None,
        },
        Err(err) => AdmittedComponentsOutcome {
            ok: false,
            components: None,
            error: Some(NativeError::from_core(&err)),
        },
    }
}

/// Validate an observed directory entry name against `observed-name.schema.json`.
#[napi]
pub fn validate_observed_entry_name_native(name: String) -> SimpleOutcome {
    match validate_observed_entry_name(&name) {
        Ok(()) => SimpleOutcome {
            ok: true,
            error: None,
        },
        Err(err) => SimpleOutcome {
            ok: false,
            error: Some(NativeError::from_core(&err)),
        },
    }
}

/// Open a directory as a held root handle (`open_root`).
#[napi]
pub fn open_root_native(path: String, opts: Option<NativeRootOptions>) -> OpenRootOutcome {
    let raw_opts = opts.unwrap_or_default();
    let capabilities = match parse_capabilities(raw_opts.capabilities) {
        Ok(c) => c,
        Err(e) => {
            return OpenRootOutcome {
                ok: false,
                handle_id: None,
                lifetime_generation: None,
                identity: None,
                identity_error: None,
                error: Some(e),
            }
        }
    };
    let expected_identity = match raw_opts.expected_identity {
        Some(ref id_dto) => match id_dto.to_core() {
            Some(id) => Some(id),
            None => {
                return OpenRootOutcome {
                    ok: false,
                    handle_id: None,
                    lifetime_generation: None,
                    identity: None,
                    identity_error: None,
                    error: Some(NativeError::io("malformed expected_identity")),
                }
            }
        },
        None => None,
    };

    match Root::open_with(
        &path,
        &RootOptions {
            capabilities,
            expected_identity,
        },
    ) {
        Ok(root) => {
            let Some(gen) = generation_to_js(root.lifetime_generation()) else {
                return OpenRootOutcome {
                    ok: false,
                    handle_id: None,
                    lifetime_generation: None,
                    identity: None,
                    identity_error: None,
                    error: Some(NativeError::io(
                        "lifetime_generation exceeds the JS safe range",
                    )),
                };
            };
            let (id, identity_error) = match root.identity() {
                Ok(id) => (Some(NativeObjectId::from_core(&id)), None),
                Err(e) => (None, Some(NativeError::from_core(&e))),
            };
            let hid = alloc_handle_id();
            root_table().lock().unwrap().insert(hid, root);
            OpenRootOutcome {
                ok: true,
                handle_id: Some(hid),
                lifetime_generation: Some(gen),
                identity: id,
                identity_error,
                error: None,
            }
        }
        Err(err) => OpenRootOutcome {
            ok: false,
            handle_id: None,
            lifetime_generation: None,
            identity: None,
            identity_error: None,
            error: Some(NativeError::from_core(&err)),
        },
    }
}

/// Close a held root handle immediately.
#[napi]
pub fn close_root_native(handle_id: u32) -> bool {
    root_table().lock().unwrap().remove(&handle_id).is_some()
}

/// Inspect metadata and identity of a held root handle (`stat`).
#[napi]
pub fn stat_root_native(
    handle_id: u32,
    generation: f64,
    caps: Option<NativeCapabilities>,
) -> StatOutcome {
    let table = root_table().lock().unwrap();
    let Some(root) = table.get(&handle_id) else {
        return StatOutcome {
            ok: false,
            kind: None,
            identity: None,
            size: None,
            error: Some(NativeError::io("stale or closed root handle")),
        };
    };
    let capabilities = match parse_capabilities(caps) {
        Ok(c) => c,
        Err(e) => {
            return StatOutcome {
                ok: false,
                kind: None,
                identity: None,
                size: None,
                error: Some(e),
            }
        }
    };
    match root.stat_with(generation_from_js(generation), capabilities) {
        Ok(st) => StatOutcome {
            ok: true,
            kind: Some(st.kind.id().to_owned()),
            identity: Some(NativeObjectId::from_core(&st.identity)),
            size: st.byte_length.map(|n| n as f64),
            error: None,
        },
        Err(err) => StatOutcome {
            ok: false,
            kind: None,
            identity: None,
            size: None,
            error: Some(NativeError::from_core(&err)),
        },
    }
}

/// Resolve `name` under `profile` relative to `root_id` and read at most `max_bytes` from a regular file.
#[napi]
pub fn open_read_native(
    root_id: u32,
    profile: String,
    name: String,
    opts: Option<NativeReadOptions>,
) -> OpenReadOutcome {
    let prof = match parse_profile(&profile) {
        Ok(p) => p,
        Err(e) => {
            return OpenReadOutcome {
                ok: false,
                data: None,
                byte_length: None,
                handle_id: None,
                lifetime_generation: None,
                identity: None,
                identity_error: None,
                error: Some(e),
            }
        }
    };
    let raw_opts = opts.unwrap_or_default();
    let capabilities = match parse_capabilities(raw_opts.capabilities) {
        Ok(c) => c,
        Err(e) => {
            return OpenReadOutcome {
                ok: false,
                data: None,
                byte_length: None,
                handle_id: None,
                lifetime_generation: None,
                identity: None,
                identity_error: None,
                error: Some(e),
            }
        }
    };
    let max_bytes = match parse_max_bytes(raw_opts.max_bytes) {
        Ok(n) => n,
        Err(e) => {
            return OpenReadOutcome {
                ok: false,
                data: None,
                byte_length: None,
                handle_id: None,
                lifetime_generation: None,
                identity: None,
                identity_error: None,
                error: Some(e),
            }
        }
    };
    let max_symlink_hops = match parse_max_symlink_hops(raw_opts.max_symlink_hops) {
        Ok(h) => h,
        Err(e) => {
            return OpenReadOutcome {
                ok: false,
                data: None,
                byte_length: None,
                handle_id: None,
                lifetime_generation: None,
                identity: None,
                identity_error: None,
                error: Some(e),
            }
        }
    };

    let res = {
        let table = root_table().lock().unwrap();
        let Some(root) = table.get(&root_id) else {
            return OpenReadOutcome {
                ok: false,
                data: None,
                byte_length: None,
                handle_id: None,
                lifetime_generation: None,
                identity: None,
                identity_error: None,
                error: Some(NativeError::io("stale or closed root handle")),
            };
        };
        root.open_read_with(
            prof,
            &name,
            &ReadOptions {
                max_bytes,
                max_symlink_hops,
                capabilities,
            },
        )
    };

    match res {
        Ok((bytes, held)) => {
            let len = bytes.len() as f64;
            let Some(gen) = generation_to_js(held.lifetime_generation()) else {
                return OpenReadOutcome {
                    ok: false,
                    data: None,
                    byte_length: None,
                    handle_id: None,
                    lifetime_generation: None,
                    identity: None,
                    identity_error: None,
                    error: Some(NativeError::io(
                        "lifetime_generation exceeds the JS safe range",
                    )),
                };
            };
            let (id, identity_error) = match held.identity() {
                Ok(id) => (Some(NativeObjectId::from_core(&id)), None),
                Err(e) => (None, Some(NativeError::from_core(&e))),
            };
            let fid = alloc_handle_id();
            file_table().lock().unwrap().insert(fid, held);
            OpenReadOutcome {
                ok: true,
                data: Some(Buffer::from(bytes)),
                byte_length: Some(len),
                handle_id: Some(fid),
                lifetime_generation: Some(gen),
                identity: id,
                identity_error,
                error: None,
            }
        }
        Err(err) => OpenReadOutcome {
            ok: false,
            data: None,
            byte_length: None,
            handle_id: None,
            lifetime_generation: None,
            identity: None,
            identity_error: None,
            error: Some(NativeError::from_core(&err)),
        },
    }
}

/// Exclusively create a new regular file relative to `root_id` (`create_exclusive`).
#[napi]
pub fn create_exclusive_native(
    root_id: u32,
    profile: String,
    name: String,
    opts: Option<NativeCreateOptions>,
) -> CreateExclusiveOutcome {
    let prof = match parse_profile(&profile) {
        Ok(p) => p,
        Err(e) => {
            return CreateExclusiveOutcome {
                ok: false,
                handle_id: None,
                lifetime_generation: None,
                identity: None,
                identity_error: None,
                error: Some(e),
            }
        }
    };
    let raw_opts = opts.unwrap_or_default();
    let capabilities = match parse_capabilities(raw_opts.capabilities) {
        Ok(c) => c,
        Err(e) => {
            return CreateExclusiveOutcome {
                ok: false,
                handle_id: None,
                lifetime_generation: None,
                identity: None,
                identity_error: None,
                error: Some(e),
            }
        }
    };
    let max_symlink_hops = match parse_max_symlink_hops(raw_opts.max_symlink_hops) {
        Ok(h) => h,
        Err(e) => {
            return CreateExclusiveOutcome {
                ok: false,
                handle_id: None,
                lifetime_generation: None,
                identity: None,
                identity_error: None,
                error: Some(e),
            }
        }
    };

    let res = {
        let table = root_table().lock().unwrap();
        let Some(root) = table.get(&root_id) else {
            return CreateExclusiveOutcome {
                ok: false,
                handle_id: None,
                lifetime_generation: None,
                identity: None,
                identity_error: None,
                error: Some(NativeError::io("stale or closed root handle")),
            };
        };
        root.create_exclusive_with(
            prof,
            &name,
            &CreateOptions {
                max_symlink_hops,
                capabilities,
            },
        )
    };

    match res {
        Ok(held) => {
            let Some(gen) = generation_to_js(held.lifetime_generation()) else {
                return CreateExclusiveOutcome {
                    ok: false,
                    handle_id: None,
                    lifetime_generation: None,
                    identity: None,
                    identity_error: None,
                    error: Some(NativeError::io(
                        "lifetime_generation exceeds the JS safe range",
                    )),
                };
            };
            let (id, identity_error) = match held.identity() {
                Ok(id) => (Some(NativeObjectId::from_core(&id)), None),
                Err(e) => (None, Some(NativeError::from_core(&e))),
            };
            let fid = alloc_handle_id();
            file_table().lock().unwrap().insert(fid, held);
            CreateExclusiveOutcome {
                ok: true,
                handle_id: Some(fid),
                lifetime_generation: Some(gen),
                identity: id,
                identity_error,
                error: None,
            }
        }
        Err(err) => CreateExclusiveOutcome {
            ok: false,
            handle_id: None,
            lifetime_generation: None,
            identity: None,
            identity_error: None,
            error: Some(NativeError::from_core(&err)),
        },
    }
}

/// Enumerate immediate directory entries relative to `root_id` (`read_dir`).
#[napi]
pub fn read_dir_native(
    root_id: u32,
    profile: String,
    name: String,
    opts: Option<NativeReadDirOptions>,
) -> ReadDirOutcome {
    let prof = match parse_profile(&profile) {
        Ok(p) => p,
        Err(e) => {
            return ReadDirOutcome {
                ok: false,
                entries: None,
                error: Some(e),
            }
        }
    };
    let raw_opts = opts.unwrap_or_default();
    let capabilities = match parse_capabilities(raw_opts.capabilities) {
        Ok(c) => c,
        Err(e) => {
            return ReadDirOutcome {
                ok: false,
                entries: None,
                error: Some(e),
            }
        }
    };
    let max_entries = match parse_max_entries(raw_opts.max_entries) {
        Ok(n) => n,
        Err(e) => {
            return ReadDirOutcome {
                ok: false,
                entries: None,
                error: Some(e),
            }
        }
    };
    let max_symlink_hops = match parse_max_symlink_hops(raw_opts.max_symlink_hops) {
        Ok(h) => h,
        Err(e) => {
            return ReadDirOutcome {
                ok: false,
                entries: None,
                error: Some(e),
            }
        }
    };

    let res = {
        let table = root_table().lock().unwrap();
        let Some(root) = table.get(&root_id) else {
            return ReadDirOutcome {
                ok: false,
                entries: None,
                error: Some(NativeError::io("stale or closed root handle")),
            };
        };
        root.read_dir_with(
            prof,
            &name,
            &ReadDirOptions {
                max_entries,
                max_symlink_hops,
                capabilities,
                ..ReadDirOptions::new(max_entries)
            },
        )
    };

    match res {
        Ok(entries) => ReadDirOutcome {
            ok: true,
            entries: Some(
                entries
                    .into_iter()
                    .map(|e| NativeDirEntry {
                        name: e.name,
                        kind: e.kind.id().to_owned(),
                    })
                    .collect(),
            ),
            error: None,
        },
        Err(err) => ReadDirOutcome {
            ok: false,
            entries: None,
            error: Some(NativeError::from_core(&err)),
        },
    }
}

/// Walk below the start directory `name` relative to `root_id` (`walk`).
#[napi]
pub fn walk_native(
    root_id: u32,
    profile: String,
    name: String,
    opts: NativeWalkOptions,
) -> WalkOutcome {
    match walk_inner(root_id, &profile, &name, opts) {
        Ok(w) => WalkOutcome {
            ok: true,
            resolved_path: Some(w.resolved_path),
            entries: Some(
                w.entries
                    .into_iter()
                    .map(|e| NativeWalkEntry {
                        observed_path: e.observed_path,
                        kind: e.kind.id().to_owned(),
                        depth: e.depth,
                        descent: e.descent.id().to_owned(),
                    })
                    .collect(),
            ),
            depth_pruned: Some(w.depth_pruned),
            error: None,
        },
        Err(e) => WalkOutcome {
            ok: false,
            resolved_path: None,
            entries: None,
            depth_pruned: None,
            error: Some(e),
        },
    }
}

fn walk_inner(
    root_id: u32,
    profile: &str,
    name: &str,
    opts: NativeWalkOptions,
) -> std::result::Result<Walk, NativeError> {
    let prof = parse_profile(profile)?;
    let capabilities = parse_capabilities(opts.capabilities)?;
    // Exact non-negative safe integers; the operation applies its own ranges
    // (max_entries 0..=131072, max_depth 1..=256).
    let max_entries = js_safe_integer(opts.max_entries)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| NativeError::invalid_name("invalid max_entries"))?;
    let max_depth = js_safe_integer(opts.max_depth)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| NativeError::invalid_name("invalid max_depth"))?;
    let max_symlink_hops = parse_max_symlink_hops(opts.max_symlink_hops)?;
    let table = root_table().lock().unwrap();
    let root = table
        .get(&root_id)
        .ok_or_else(|| NativeError::io("stale or closed root handle"))?;
    root.walk_with(
        prof,
        name,
        &WalkOptions {
            max_entries,
            max_depth,
            max_symlink_hops,
            capabilities,
        },
    )
    .map_err(|e| NativeError::from_core(&e))
}

/// Inspect metadata and identity of a held file handle (`stat`).
#[napi]
pub fn stat_file_native(
    file_id: u32,
    generation: f64,
    caps: Option<NativeCapabilities>,
) -> StatOutcome {
    let table = file_table().lock().unwrap();
    let Some(held) = table.get(&file_id) else {
        return StatOutcome {
            ok: false,
            kind: None,
            identity: None,
            size: None,
            error: Some(NativeError::io("stale or closed file handle")),
        };
    };
    let capabilities = match parse_capabilities(caps) {
        Ok(c) => c,
        Err(e) => {
            return StatOutcome {
                ok: false,
                kind: None,
                identity: None,
                size: None,
                error: Some(e),
            }
        }
    };
    match held.stat_with(generation_from_js(generation), capabilities) {
        Ok(st) => StatOutcome {
            ok: true,
            kind: Some(st.kind.id().to_owned()),
            identity: Some(NativeObjectId::from_core(&st.identity)),
            size: st.byte_length.map(|n| n as f64),
            error: None,
        },
        Err(err) => StatOutcome {
            ok: false,
            kind: None,
            identity: None,
            size: None,
            error: Some(NativeError::from_core(&err)),
        },
    }
}

/// Compare raw object identities of two held file handles (`same_object`).
#[napi]
pub fn same_object_native(
    left_id: u32,
    left_gen: f64,
    right_id: u32,
    right_gen: f64,
    caps: Option<NativeCapabilities>,
) -> SameObjectOutcome {
    let table = file_table().lock().unwrap();
    let (Some(left), Some(right)) = (table.get(&left_id), table.get(&right_id)) else {
        return SameObjectOutcome {
            ok: false,
            same_object: None,
            error: Some(NativeError::io("stale or closed file handle")),
        };
    };
    let capabilities = match parse_capabilities(caps) {
        Ok(c) => c,
        Err(e) => {
            return SameObjectOutcome {
                ok: false,
                same_object: None,
                error: Some(e),
            }
        }
    };
    match same_object_with(
        left,
        generation_from_js(left_gen),
        right,
        generation_from_js(right_gen),
        capabilities,
    ) {
        Ok(same) => SameObjectOutcome {
            ok: true,
            same_object: Some(same),
            error: None,
        },
        Err(err) => SameObjectOutcome {
            ok: false,
            same_object: None,
            error: Some(NativeError::from_core(&err)),
        },
    }
}

/// Close a held file handle immediately.
#[napi]
pub fn close_file_native(file_id: u32) -> bool {
    file_table().lock().unwrap().remove(&file_id).is_some()
}
