// SPDX-License-Identifier: MIT OR Apache-2.0

#![deny(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use fsprims_root::{
    admitted_components, same_object_with, validate_observed_entry_name, AdversaryLevel,
    CapabilityCell, CreateOptions, DirListing, Error, ErrorKind, HeldFile, Lookup, LookupOptions,
    Mtime, ObjectId, OpenRegularOptions, OpenedRegular, Operation, PolicyReason, Profile,
    ReadDirOptions, ReadOptions, RequestCapabilities, Root, RootOptions, Stat, Walk, WalkEntry,
    WalkOptions, DEFAULT_MAX_SYMLINK_HOPS, MAX_READ_DIR_ENTRIES, SUPPORTED_PROFILES,
};

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonVal {
    Null,
    Bool(bool),
    Int(u64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    fn as_arr(&self) -> Option<&[JsonVal]> {
        match self {
            Self::Arr(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    fn as_obj(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            Self::Obj(o) => Some(o),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&JsonVal> {
        self.as_obj()?.get(key)
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(raw: &'a str) -> std::result::Result<JsonVal, String> {
        let mut p = Self {
            bytes: raw.as_bytes(),
            pos: 0,
        };
        let v = p.parse_value()?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err("trailing characters after JSON document".to_owned());
        }
        Ok(v)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> std::result::Result<u8, String> {
        let b = self
            .peek()
            .ok_or_else(|| "unexpected end of JSON".to_owned())?;
        self.pos += 1;
        Ok(b)
    }

    fn parse_value(&mut self) -> std::result::Result<JsonVal, String> {
        self.skip_ws();
        match self.peek().ok_or_else(|| "unexpected EOF".to_owned())? {
            b'"' => Ok(JsonVal::Str(self.parse_string()?)),
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b't' => {
                self.expect_bytes(b"true")?;
                Ok(JsonVal::Bool(true))
            }
            b'f' => {
                self.expect_bytes(b"false")?;
                Ok(JsonVal::Bool(false))
            }
            b'n' => {
                self.expect_bytes(b"null")?;
                Ok(JsonVal::Null)
            }
            b'0'..=b'9' => self.parse_uint(),
            other => Err(format!("unexpected JSON token byte: {other}")),
        }
    }

    fn expect_bytes(&mut self, lit: &[u8]) -> std::result::Result<(), String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err("unexpected literal".to_owned())
        }
    }

    fn parse_uint(&mut self) -> std::result::Result<JsonVal, String> {
        let start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|e| e.to_string())?;
        let n = s.parse::<u64>().map_err(|e| e.to_string())?;
        Ok(JsonVal::Int(n))
    }

    fn parse_string(&mut self) -> std::result::Result<String, String> {
        if self.next_byte()? != b'"' {
            return Err("expected '\"'".to_owned());
        }
        let mut out = String::new();
        loop {
            let b = self.next_byte()?;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.next_byte()?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = std::str::from_utf8(
                                self.bytes
                                    .get(self.pos..self.pos + 4)
                                    .ok_or_else(|| "short unicode escape".to_owned())?,
                            )
                            .map_err(|e| e.to_string())?;
                            self.pos += 4;
                            let cp = u32::from_str_radix(hex, 16).map_err(|e| e.to_string())?;
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| "unpaired surrogate in JSON".to_owned())?;
                            out.push(ch);
                        }
                        _ => return Err(format!("invalid JSON escape: {esc}")),
                    }
                }
                _ => {
                    self.pos -= 1;
                    let rest =
                        std::str::from_utf8(&self.bytes[self.pos..]).map_err(|e| e.to_string())?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| "unexpected EOF".to_owned())?;
                    self.pos += ch.len_utf8();
                    out.push(ch);
                }
            }
        }
    }

    fn parse_array(&mut self) -> std::result::Result<JsonVal, String> {
        self.next_byte()?; // '['
        let mut arr = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(arr));
        }
        loop {
            arr.push(self.parse_value()?);
            self.skip_ws();
            match self.next_byte()? {
                b',' => continue,
                b']' => break,
                other => return Err(format!("expected ',' or ']', got {other}")),
            }
        }
        Ok(JsonVal::Arr(arr))
    }

    fn parse_object(&mut self) -> std::result::Result<JsonVal, String> {
        self.next_byte()?; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if map.contains_key(&key) {
                return Err(format!("duplicate JSON member: {key}"));
            }
            self.skip_ws();
            if self.next_byte()? != b':' {
                return Err("expected ':'".to_owned());
            }
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.next_byte()? {
                b',' => continue,
                b'}' => break,
                other => return Err(format!("expected ',' or '}}', got {other}")),
            }
        }
        Ok(JsonVal::Obj(map))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecipeNode {
    path: String,
    kind: String,
    target: Option<String>,
    outside_root: bool,
    byte_length: Option<u64>,
    /// The recipe's symbolic stat identity, reported by an `include_identity` walk.
    identity: Option<JsonVal>,
    /// The recipe's native `mtime` (`{seconds, nanoseconds}`).
    mtime: Option<JsonVal>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct EvalOutcome {
    outcome: String,
    category: Option<String>,
    reason: Option<String>,
    resolved_path: Option<String>,
    byte_length: Option<u64>,
    mutation: Option<String>,
    entries: Option<Vec<(String, String)>>,
    /// Symbolic identity from the logical model.
    identity: Option<JsonVal>,
    /// Identity returned by a native `stat`.
    native_identity: Option<ObjectId>,
    same_object: Option<bool>,
    /// `walk` entries: (observed_path, kind, depth, descent).
    walk_entries: Option<Vec<WalkRow>>,
    depth_pruned: Option<bool>,
    /// A refused walk's observed in-root path.
    observed_path: Option<Vec<String>>,
    /// Symbolic identities an `include_identity` walk reported, by
    /// observed path (the logical model only; fsprims offers none).
    walk_identities: Option<Vec<(Vec<String>, JsonVal)>>,
    /// `lookup` / `stat` kind.
    kind: Option<String>,
    /// `mtime` as its wire object.
    mtime: Option<JsonVal>,
    /// Symbolic `parent_identity` (the logical model).
    parent_identity: Option<JsonVal>,
    /// Symbolic `directory_identity` (the logical model).
    directory_identity: Option<JsonVal>,
    /// Metadata-listing fields per entry name: `mtime`, `byte_length`, and
    /// (the logical model) `identity`.
    entry_meta: Option<BTreeMap<String, BTreeMap<String, JsonVal>>>,
    matches_pre_open_identity: Option<bool>,
    matches_pre_open_parent_identity: Option<bool>,
}

/// The default `mtime` of a recipe node that states none.
fn default_mtime() -> JsonVal {
    mtime_json(0, 0)
}

fn mtime_json(seconds: i64, nanoseconds: u32) -> JsonVal {
    JsonVal::Obj(BTreeMap::from([
        ("seconds".to_owned(), JsonVal::Str(seconds.to_string())),
        (
            "nanoseconds".to_owned(),
            JsonVal::Int(u64::from(nanoseconds)),
        ),
    ]))
}

/// `(seconds, nanoseconds)` of a wire `mtime`.
fn mtime_parts(v: &JsonVal) -> (i64, u32) {
    let seconds = str_field(v, "seconds")
        .parse::<i64>()
        .expect("mtime seconds is a decimal int64");
    let nanos = v
        .get("nanoseconds")
        .and_then(JsonVal::as_u64)
        .expect("mtime nanoseconds");
    (seconds, u32::try_from(nanos).expect("nanoseconds < 10^9"))
}

fn obs_kind(raw: &str) -> &str {
    match raw {
        "mount_boundary" => "directory",
        "fifo" => "other",
        other => other,
    }
}

type WalkRow = (Vec<String>, String, u32, String);

impl EvalOutcome {
    fn from_error(err: &Error) -> Self {
        Self {
            outcome: "refused".to_owned(),
            category: Some(err.kind().category_id().to_owned()),
            reason: err.reason().map(|r| r.reason_id().to_owned()),
            observed_path: err.observed_path().map(<[String]>::to_vec),
            ..Self::default()
        }
    }

    fn accepted() -> Self {
        Self {
            outcome: "accepted".to_owned(),
            ..Self::default()
        }
    }
}

fn parent_path(p: &str) -> &str {
    match p.rfind('/') {
        Some(idx) => &p[..idx],
        None => "",
    }
}

fn join_path(cur: &str, comp: &str) -> String {
    if cur.is_empty() {
        comp.to_owned()
    } else {
        format!("{cur}/{comp}")
    }
}

fn is_dir_kind(kind: &str) -> bool {
    kind == "directory" || kind == "mount_boundary"
}

fn str_field<'a>(v: &'a JsonVal, key: &str) -> &'a str {
    v.get(key)
        .and_then(JsonVal::as_str)
        .unwrap_or_else(|| panic!("missing string field {key}"))
}

fn build_recipe_tree(case: &JsonVal) -> BTreeMap<String, RecipeNode> {
    let mut tree = BTreeMap::new();
    tree.insert(
        String::new(),
        RecipeNode {
            path: String::new(),
            kind: "directory".to_owned(),
            target: None,
            outside_root: false,
            byte_length: None,
            identity: None,
            mtime: None,
        },
    );
    for raw in case.get("recipe").and_then(JsonVal::as_arr).unwrap_or(&[]) {
        let path = str_field(raw, "path").to_owned();
        let kind = str_field(raw, "kind").to_owned();
        let target = raw
            .get("target")
            .and_then(JsonVal::as_str)
            .map(ToOwned::to_owned);
        let anc_outside = tree
            .get(parent_path(&path))
            .map(|n| n.outside_root)
            .unwrap_or(false);
        let outside_root = anc_outside
            || raw
                .get("outside_root")
                .and_then(JsonVal::as_bool)
                .unwrap_or(false);
        let byte_length = raw.get("byte_length").and_then(JsonVal::as_u64);
        tree.insert(
            path.clone(),
            RecipeNode {
                path,
                kind,
                target,
                outside_root,
                byte_length,
                identity: raw.get("identity").cloned(),
                mtime: raw.get("mtime").cloned(),
            },
        );
    }
    tree
}

fn parse_profile(s: &str) -> Profile {
    match s {
        "containment/v0" => Profile::Containment,
        "no-links/v0" => Profile::NoLinks,
        other => panic!("unknown profile {other}"),
    }
}

fn parse_caps(raw: Option<&JsonVal>) -> RequestCapabilities {
    let Some(obj) = raw else {
        return RequestCapabilities::default();
    };
    let no_xdev = obj
        .get("no_xdev")
        .and_then(JsonVal::as_bool)
        .unwrap_or(false);
    let adversary = match obj.get("adversary").and_then(JsonVal::as_str) {
        Some("concurrent_rename_resistant") => AdversaryLevel::ConcurrentRenameResistant,
        _ => AdversaryLevel::StableTree,
    };
    RequestCapabilities { no_xdev, adversary }
}

/// The runtime's filesystem-type policy: operations refused on the root's
/// filesystem (`root_fs_refused_ops`) and, per `mount_boundary` path, on that
/// mounted filesystem (`mount_fs_refused_ops`).
struct FsTypePolicy {
    root: BTreeSet<String>,
    mounts: BTreeMap<String, BTreeSet<String>>,
}

impl FsTypePolicy {
    fn from_case(case: &JsonVal) -> Self {
        let runtime = case.get("runtime");
        let ops = |v: Option<&JsonVal>| -> BTreeSet<String> {
            v.and_then(JsonVal::as_arr)
                .unwrap_or(&[])
                .iter()
                .map(|o| o.as_str().expect("refused op").to_owned())
                .collect()
        };
        let root = ops(runtime.and_then(|r| r.get("root_fs_refused_ops")));
        let mut mounts = BTreeMap::new();
        for item in runtime
            .and_then(|r| r.get("mount_fs_refused_ops"))
            .and_then(JsonVal::as_arr)
            .unwrap_or(&[])
        {
            let path = str_field(item, "path").to_owned();
            let refused = ops(item.get("refused_ops"));
            assert!(
                mounts.insert(path.clone(), refused).is_none(),
                "duplicate mount_fs_refused_ops path: {path}"
            );
        }
        Self { root, mounts }
    }

    /// The refused-op set of the deepest mount enclosing `path` (the path
    /// itself included), else the root's.
    fn effective(&self, path: &str) -> &BTreeSet<String> {
        let mut cur = path;
        while !cur.is_empty() {
            if let Some(refused) = self.mounts.get(cur) {
                return refused;
            }
            cur = parent_path(cur);
        }
        &self.root
    }
}

fn fs_type_refusal_error() -> Error {
    Error::new(
        ErrorKind::UnsupportedCapability,
        "refused on this filesystem type",
    )
}

fn fs_type_refusal() -> EvalOutcome {
    EvalOutcome::from_error(&fs_type_refusal_error())
}

fn evaluate_logical_case(case: &JsonVal, tree: &mut BTreeMap<String, RecipeNode>) -> EvalOutcome {
    let op = str_field(case, "operation");
    let prof = parse_profile(str_field(case, "profile"));
    let fs_type = FsTypePolicy::from_case(case);

    if op == "stat" || op == "same_object" {
        let req = case.get("access_request").unwrap();
        let mut table = BTreeMap::new();
        if let Some(handles) = case
            .get("runtime")
            .and_then(|r| r.get("live_handles"))
            .and_then(JsonVal::as_arr)
        {
            for h in handles {
                let name = str_field(h, "handle").to_owned();
                let gen = h.get("generation").and_then(JsonVal::as_u64).unwrap();
                let obj = h.get("object").unwrap().clone();
                table.insert(name, (gen, obj, h.get("metadata").cloned()));
            }
        }
        let lookup = |r: &str, g: u64| -> std::result::Result<JsonVal, Error> {
            match table.get(r) {
                Some((live_gen, obj, _)) if *live_gen == g => Ok(obj.clone()),
                _ => Err(Error::new(ErrorKind::Io, "stale handle")),
            }
        };
        let caps = parse_caps(req.get("capabilities"));
        let unsupported =
            caps.no_xdev || caps.adversary == AdversaryLevel::ConcurrentRenameResistant;
        if op == "stat" {
            let h = str_field(req, "handle");
            let g = req
                .get("lifetime_generation")
                .and_then(JsonVal::as_u64)
                .unwrap();
            let left = match lookup(h, g) {
                Ok(v) => v,
                Err(e) => return EvalOutcome::from_error(&e),
            };
            if unsupported {
                return EvalOutcome::from_error(&Error::new(
                    ErrorKind::UnsupportedCapability,
                    "unsupported",
                ));
            }
            if fs_type.root.contains(op) {
                return fs_type_refusal();
            }
            // A handle that states no metadata is an empty regular file at
            // the epoch, as in the vendored interpreter.
            let meta = table[h].2.clone();
            let kind = meta
                .as_ref()
                .map_or("regular_file", |m| str_field(m, "kind"))
                .to_owned();
            let byte_length = (kind == "regular_file").then(|| {
                meta.as_ref()
                    .and_then(|m| m.get("byte_length"))
                    .and_then(JsonVal::as_u64)
                    .unwrap_or(0)
            });
            return EvalOutcome {
                identity: Some(left),
                mtime: Some(
                    meta.as_ref()
                        .and_then(|m| m.get("mtime"))
                        .cloned()
                        .unwrap_or_else(default_mtime),
                ),
                byte_length,
                kind: Some(kind),
                ..EvalOutcome::accepted()
            };
        }
        let lg = req
            .get("left_generation")
            .and_then(JsonVal::as_u64)
            .unwrap();
        let rg = req
            .get("right_generation")
            .and_then(JsonVal::as_u64)
            .unwrap();
        let left = match lookup(str_field(req, "left_handle"), lg) {
            Ok(v) => v,
            Err(e) => return EvalOutcome::from_error(&e),
        };
        let right = match lookup(str_field(req, "right_handle"), rg) {
            Ok(v) => v,
            Err(e) => return EvalOutcome::from_error(&e),
        };
        if unsupported {
            return EvalOutcome::from_error(&Error::new(
                ErrorKind::UnsupportedCapability,
                "unsupported",
            ));
        }
        if fs_type.root.contains(op) {
            return fs_type_refusal();
        }
        if left.get("kind") != right.get("kind") {
            return EvalOutcome::from_error(&Error::new(
                ErrorKind::UnsupportedCapability,
                "incompatible kinds",
            ));
        }
        return EvalOutcome {
            same_object: Some(left == right),
            ..EvalOutcome::accepted()
        };
    }

    if op == "open_root" {
        let req = case.get("access_request").unwrap();
        let Some(binding) = root_binding(case) else {
            return EvalOutcome::from_error(&Error::new(ErrorKind::Io, "unmapped root_ref"));
        };
        let caps = parse_caps(req.get("capabilities"));
        if caps.no_xdev || caps.adversary == AdversaryLevel::ConcurrentRenameResistant {
            return EvalOutcome::from_error(&Error::new(
                ErrorKind::UnsupportedCapability,
                "unsupported",
            ));
        }
        // An expected-identity open needs stat on the root's filesystem.
        if fs_type.root.contains(op)
            || (req.get("expected_identity").is_some() && fs_type.root.contains("stat"))
        {
            return fs_type_refusal();
        }
        let root_path = str_field(binding, "path");
        let Some(node) = tree.get(root_path) else {
            return EvalOutcome::from_error(&Error::new(ErrorKind::NotFound, "missing root"));
        };
        if node.kind == "symlink" {
            return EvalOutcome::from_error(&Error::policy_denied(
                PolicyReason::LinkRefused,
                "root symlink",
            ));
        }
        if node.kind == "fifo" {
            return EvalOutcome::from_error(&Error::policy_denied(
                PolicyReason::SpecialFile,
                "root fifo",
            ));
        }
        if !is_dir_kind(&node.kind) {
            return EvalOutcome::from_error(&Error::new(ErrorKind::WrongType, "not a directory"));
        }
        if let Some(exp_id) = req.get("expected_identity") {
            // The binding's identity is the only observation; without one the
            // admission fails closed rather than reporting a mismatch.
            match binding.get("identity") {
                None => {
                    return EvalOutcome::from_error(&Error::new(
                        ErrorKind::UnsupportedCapability,
                        "no observed root identity",
                    ))
                }
                Some(id) if id != exp_id => {
                    return EvalOutcome::from_error(&Error::policy_denied(
                        PolicyReason::IdentityMismatch,
                        "identity mismatch",
                    ))
                }
                Some(_) => {}
            }
        }
        return EvalOutcome {
            resolved_path: Some(root_path.to_owned()),
            ..EvalOutcome::accepted()
        };
    }

    let name = str_field(case, "name");
    let components: Vec<String> = match admitted_components(name, prof, false) {
        Ok(c) => c.into_iter().map(str::to_owned).collect(),
        Err(e) => return EvalOutcome::from_error(&e),
    };
    if op == "lookup" && matches!(components.last().map(String::as_str), Some("." | "..")) {
        return EvalOutcome::from_error(&Error::new(ErrorKind::InvalidName, "final dot"));
    }
    let caps = parse_caps(case.get("request"));
    if caps.adversary == AdversaryLevel::ConcurrentRenameResistant {
        return EvalOutcome::from_error(&Error::new(
            ErrorKind::UnsupportedCapability,
            "concurrent adversary unsupported",
        ));
    }
    let no_xdev_avail = case
        .get("runtime")
        .and_then(|r| r.get("no_xdev_available"))
        .and_then(JsonVal::as_bool)
        .unwrap_or(false);
    if caps.no_xdev && !no_xdev_avail {
        return EvalOutcome::from_error(&Error::new(
            ErrorKind::UnsupportedCapability,
            "no_xdev unavailable",
        ));
    }
    // open_regular and lookup are graded on the filesystems of the objects
    // they reach, not on the root's.
    if op != "open_regular" && op != "lookup" && fs_type.root.contains(op) {
        return fs_type_refusal();
    }
    let runtime_flag = |key: &str| {
        case.get("runtime")
            .and_then(|r| r.get(key))
            .and_then(JsonVal::as_bool)
            .unwrap_or(false)
    };
    // Capability selection precedes resolution.
    let metadata = case.get("metadata").and_then(JsonVal::as_bool) == Some(true);
    if op == "read_dir" && metadata && !runtime_flag("read_dir_entry_metadata_supported") {
        return fs_type_refusal();
    }
    if op == "walk"
        && case.get("include_identity").and_then(JsonVal::as_bool) == Some(true)
        && !runtime_flag("walk_entry_identity_supported")
    {
        return fs_type_refusal();
    }
    let root_identity = case
        .get("runtime")
        .and_then(|r| r.get("root_identity"))
        .cloned();
    let dir_identity = |tree: &BTreeMap<String, RecipeNode>, path: &str| -> Option<JsonVal> {
        if path.is_empty() {
            root_identity.clone()
        } else {
            tree[path].identity.clone()
        }
    };
    let max_hops = case
        .get("max_symlink_hops")
        .and_then(JsonVal::as_u64)
        .map(|n| n as u8)
        .unwrap_or(DEFAULT_MAX_SYMLINK_HOPS);

    let walk = |parts: &[String],
                tree: &BTreeMap<String, RecipeNode>|
     -> std::result::Result<String, Error> {
        let mut pending: Vec<String> = parts.to_vec();
        let mut current = String::new();
        let mut hops = 0u8;
        while !pending.is_empty() {
            let cur_node = tree.get(&current).unwrap();
            if !is_dir_kind(&cur_node.kind) {
                return Err(Error::new(ErrorKind::WrongType, "not a directory"));
            }
            if cur_node.outside_root {
                return Err(Error::policy_denied(PolicyReason::Escape, "escaped"));
            }
            let comp = pending.remove(0);
            if comp == "." {
                continue;
            }
            if comp == ".." {
                if current.is_empty() {
                    return Err(Error::policy_denied(PolicyReason::Escape, "escaped root"));
                }
                current = parent_path(&current).to_owned();
                continue;
            }
            let next_path = join_path(&current, &comp);
            let Some(node) = tree.get(&next_path) else {
                return Err(Error::new(ErrorKind::NotFound, "not found"));
            };
            if node.outside_root {
                return Err(Error::policy_denied(PolicyReason::Escape, "outside root"));
            }
            if caps.no_xdev && node.kind == "mount_boundary" {
                return Err(Error::policy_denied(
                    PolicyReason::CrossDevice,
                    "mount boundary",
                ));
            }
            if node.kind == "symlink" {
                if prof == Profile::NoLinks {
                    return Err(Error::policy_denied(
                        PolicyReason::LinkRefused,
                        "symlink refused",
                    ));
                }
                if hops >= max_hops {
                    return Err(Error::policy_denied(PolicyReason::HopLimit, "hop limit"));
                }
                hops += 1;
                let mut target_parts: Vec<String> =
                    admitted_components(node.target.as_deref().unwrap_or(""), prof, true)?
                        .into_iter()
                        .map(str::to_owned)
                        .collect();
                target_parts.extend(pending);
                pending = target_parts;
                continue;
            }
            if node.kind == "fifo" {
                return Err(Error::policy_denied(PolicyReason::SpecialFile, "fifo"));
            }
            current = next_path;
        }
        Ok(current)
    };

    if op == "lookup" {
        let (leaf, parent_parts) = components.split_last().unwrap();
        let parent = match walk(parent_parts, tree) {
            Ok(p) => p,
            Err(e) => return EvalOutcome::from_error(&e),
        };
        if !is_dir_kind(&tree[&parent].kind) {
            return EvalOutcome::from_error(&Error::new(ErrorKind::WrongType, "not a directory"));
        }
        if fs_type.effective(&parent).contains("stat") {
            return fs_type_refusal();
        }
        let Some(parent_id) = dir_identity(tree, &parent) else {
            return fs_type_refusal();
        };
        let target = join_path(&parent, leaf);
        if !fs_type.mounts.contains_key(&target) && fs_type.effective(&parent).contains("lookup") {
            return fs_type_refusal();
        }
        let Some(node) = tree.get(&target) else {
            return EvalOutcome::from_error(&Error::new(ErrorKind::NotFound, "not found"));
        };
        if node.outside_root {
            return EvalOutcome::from_error(&Error::policy_denied(PolicyReason::Escape, "outside"));
        }
        if caps.no_xdev && node.kind == "mount_boundary" {
            return EvalOutcome::from_error(&Error::policy_denied(
                PolicyReason::CrossDevice,
                "mount boundary",
            ));
        }
        if prof == Profile::NoLinks && node.kind == "symlink" {
            return EvalOutcome::from_error(&Error::policy_denied(
                PolicyReason::LinkRefused,
                "symlink refused",
            ));
        }
        if prof == Profile::NoLinks && node.kind == "reparse_point" {
            return EvalOutcome::from_error(&Error::policy_denied(
                PolicyReason::ReparseRefused,
                "reparse refused",
            ));
        }
        let leaf_refused = fs_type.effective(&target);
        if leaf_refused.contains("lookup") || leaf_refused.contains("stat") {
            return fs_type_refusal();
        }
        let Some(id) = node.identity.clone() else {
            return fs_type_refusal();
        };
        let kind = obs_kind(&node.kind).to_owned();
        return EvalOutcome {
            resolved_path: Some(target.clone()),
            byte_length: (kind == "regular_file").then(|| node.byte_length.unwrap_or(0)),
            kind: Some(kind),
            identity: Some(id),
            mtime: Some(node.mtime.clone().unwrap_or_else(default_mtime)),
            parent_identity: Some(parent_id),
            ..EvalOutcome::accepted()
        };
    }

    if op == "open_regular" {
        let refuse = |e: Error| EvalOutcome::from_error(&e);
        let mut pending: Vec<String> = components.clone();
        let mut current = String::new();
        let mut hops = 0u8;
        loop {
            let cur = &tree[&current];
            if !is_dir_kind(&cur.kind) {
                return refuse(Error::new(ErrorKind::WrongType, "not a directory"));
            }
            if cur.outside_root {
                return refuse(Error::policy_denied(PolicyReason::Escape, "escaped"));
            }
            if pending.is_empty() {
                return refuse(Error::new(ErrorKind::WrongType, "final dot is a directory"));
            }
            if pending.len() > 1 || pending[0] == "." || pending[0] == ".." {
                let comp = pending.remove(0);
                if comp == "." {
                    continue;
                }
                if comp == ".." {
                    if current.is_empty() {
                        return refuse(Error::policy_denied(PolicyReason::Escape, "escaped root"));
                    }
                    current = parent_path(&current).to_owned();
                    continue;
                }
                let next = join_path(&current, &comp);
                let Some(node) = tree.get(&next) else {
                    return refuse(Error::new(ErrorKind::NotFound, "not found"));
                };
                if node.outside_root {
                    return refuse(Error::policy_denied(PolicyReason::Escape, "outside root"));
                }
                if caps.no_xdev && node.kind == "mount_boundary" {
                    return refuse(Error::policy_denied(PolicyReason::CrossDevice, "mount"));
                }
                if node.kind == "symlink" {
                    if prof == Profile::NoLinks {
                        return refuse(Error::policy_denied(PolicyReason::LinkRefused, "link"));
                    }
                    if hops >= max_hops {
                        return refuse(Error::policy_denied(PolicyReason::HopLimit, "hops"));
                    }
                    hops += 1;
                    let mut target_parts: Vec<String> =
                        match admitted_components(node.target.as_deref().unwrap_or(""), prof, true)
                        {
                            Ok(p) => p.into_iter().map(str::to_owned).collect(),
                            Err(e) => return refuse(e),
                        };
                    target_parts.extend(pending);
                    pending = target_parts;
                    continue;
                }
                if node.kind == "fifo" {
                    return refuse(Error::policy_denied(PolicyReason::SpecialFile, "fifo"));
                }
                current = next;
                continue;
            }
            let leaf = pending[0].clone();
            let target = join_path(&current, &leaf);
            let candidate = tree.get(&target);
            if let Some(link) = candidate
                .filter(|c| prof == Profile::Containment && !c.outside_root && c.kind == "symlink")
            {
                if hops >= max_hops {
                    return refuse(Error::policy_denied(PolicyReason::HopLimit, "hops"));
                }
                hops += 1;
                pending =
                    match admitted_components(link.target.as_deref().unwrap_or(""), prof, true) {
                        Ok(p) => p.into_iter().map(str::to_owned).collect(),
                        Err(e) => return refuse(e),
                    };
                continue;
            }
            let parent_refused = fs_type.effective(&current);
            if parent_refused.contains("stat") {
                return fs_type_refusal();
            }
            let Some(parent_id) = dir_identity(tree, &current) else {
                return fs_type_refusal();
            };
            if !fs_type.mounts.contains_key(&target) && parent_refused.contains("open_regular") {
                return fs_type_refusal();
            }
            let Some(node) = candidate else {
                return refuse(Error::new(ErrorKind::NotFound, "not found"));
            };
            if node.outside_root {
                return refuse(Error::policy_denied(PolicyReason::Escape, "outside root"));
            }
            if caps.no_xdev && node.kind == "mount_boundary" {
                return refuse(Error::policy_denied(PolicyReason::CrossDevice, "mount"));
            }
            if node.kind == "symlink" {
                return refuse(Error::policy_denied(PolicyReason::LinkRefused, "link"));
            }
            if node.kind == "reparse_point" {
                return refuse(Error::policy_denied(
                    PolicyReason::ReparseRefused,
                    "reparse",
                ));
            }
            let leaf_refused = fs_type.effective(&target);
            if leaf_refused.contains("open_regular") || leaf_refused.contains("stat") {
                return fs_type_refusal();
            }
            if node.kind == "fifo" {
                return refuse(Error::policy_denied(PolicyReason::SpecialFile, "fifo"));
            }
            if node.kind != "regular_file" {
                return refuse(Error::new(ErrorKind::WrongType, "not a regular file"));
            }
            let Some(id) = node.identity.clone() else {
                return fs_type_refusal();
            };
            return EvalOutcome {
                resolved_path: Some(target.clone()),
                identity: Some(id),
                byte_length: Some(node.byte_length.unwrap_or(0)),
                mtime: Some(node.mtime.clone().unwrap_or_else(default_mtime)),
                parent_identity: Some(parent_id),
                ..EvalOutcome::accepted()
            };
        }
    }

    if op == "create_exclusive" {
        let (leaf, parent_parts) = components.split_last().unwrap();
        let dir_path = match walk(parent_parts, tree) {
            Ok(p) => p,
            Err(e) => return EvalOutcome::from_error(&e),
        };
        if !is_dir_kind(&tree[&dir_path].kind) {
            return EvalOutcome::from_error(&Error::new(ErrorKind::WrongType, "not a directory"));
        }
        // Refused on the directory's filesystem: before any mutation.
        if fs_type.effective(&dir_path).contains(op) {
            return fs_type_refusal();
        }
        let target = join_path(&dir_path, leaf);
        if leaf == "." || leaf == ".." || tree.contains_key(&target) {
            return EvalOutcome::from_error(&Error::new(ErrorKind::AlreadyExists, "exists"));
        }
        tree.insert(
            target.clone(),
            RecipeNode {
                path: target.clone(),
                kind: "regular_file".to_owned(),
                target: None,
                outside_root: false,
                byte_length: None,
                identity: None,
                mtime: None,
            },
        );
        if case
            .get("runtime")
            .and_then(|r| r.get("fault_after_create"))
            .and_then(JsonVal::as_bool)
            .unwrap_or(false)
        {
            return EvalOutcome::from_error(&Error::new(
                ErrorKind::UnknownMutationOutcome,
                "post-create fault",
            ));
        }
        return EvalOutcome {
            resolved_path: Some(target),
            mutation: Some("created".to_owned()),
            ..EvalOutcome::accepted()
        };
    }

    let resolved = match walk(&components, tree) {
        Ok(p) => p,
        Err(e) => return EvalOutcome::from_error(&e),
    };
    if fs_type.effective(&resolved).contains(op) {
        return fs_type_refusal();
    }
    let node = &tree[&resolved];
    if op == "walk" {
        return evaluate_logical_walk(case, tree, &resolved, caps.no_xdev, &fs_type);
    }
    if op == "read_dir" {
        if !is_dir_kind(&node.kind) {
            return EvalOutcome::from_error(&Error::new(ErrorKind::WrongType, "not a directory"));
        }
        let expected_dir = case.get("expected_directory_identity");
        let mut directory_identity = None;
        if metadata || expected_dir.is_some() {
            if fs_type.effective(&resolved).contains("stat") {
                return fs_type_refusal();
            }
            let Some(id) = dir_identity(tree, &resolved) else {
                return fs_type_refusal();
            };
            if expected_dir.is_some_and(|want| *want != id) {
                return EvalOutcome::from_error(&Error::policy_denied(
                    PolicyReason::IdentityMismatch,
                    "directory identity mismatch",
                ));
            }
            directory_identity = Some(id);
        }
        let max_entries = case
            .get("max_entries")
            .and_then(JsonVal::as_u64)
            .map(|n| n as usize)
            .unwrap_or(MAX_READ_DIR_ENTRIES);
        let mut entries = Vec::new();
        let mut entry_meta = BTreeMap::new();
        for (k, v) in tree.iter() {
            if k.is_empty() || parent_path(k) != resolved || v.outside_root {
                continue;
            }
            let entry_name = k.rsplit('/').next().unwrap();
            if let Err(e) = validate_observed_entry_name(entry_name) {
                return EvalOutcome::from_error(&e);
            }
            let kind = obs_kind(&v.kind);
            if metadata {
                if caps.no_xdev && v.kind == "mount_boundary" {
                    return EvalOutcome::from_error(&Error::policy_denied(
                        PolicyReason::CrossDevice,
                        "mount boundary",
                    ));
                }
                if fs_type.effective(k).contains("stat") {
                    return fs_type_refusal();
                }
                let Some(id) = v.identity.clone() else {
                    return fs_type_refusal();
                };
                let mut fields = BTreeMap::from([
                    ("identity".to_owned(), id),
                    (
                        "mtime".to_owned(),
                        v.mtime.clone().unwrap_or_else(default_mtime),
                    ),
                ]);
                if kind == "regular_file" {
                    fields.insert(
                        "byte_length".to_owned(),
                        JsonVal::Int(v.byte_length.unwrap_or(0)),
                    );
                }
                entry_meta.insert(entry_name.to_owned(), fields);
            }
            entries.push((entry_name.to_owned(), kind.to_owned()));
            if entries.len() > max_entries {
                return EvalOutcome::from_error(&Error::new(
                    ErrorKind::BoundExceeded,
                    "entry bound exceeded",
                ));
            }
        }
        return EvalOutcome {
            resolved_path: Some(resolved),
            entries: Some(entries),
            entry_meta: metadata.then_some(entry_meta),
            directory_identity,
            ..EvalOutcome::accepted()
        };
    }

    if node.kind != "regular_file" {
        return EvalOutcome::from_error(&Error::new(ErrorKind::WrongType, "not regular file"));
    }
    let max_bytes = case
        .get("max_bytes")
        .and_then(JsonVal::as_u64)
        .unwrap_or(9_007_199_254_740_991);
    let length = node.byte_length.unwrap_or(0);
    if length > max_bytes {
        return EvalOutcome::from_error(&Error::new(
            ErrorKind::BoundExceeded,
            "byte bound exceeded",
        ));
    }
    EvalOutcome {
        resolved_path: Some(resolved),
        byte_length: Some(length),
        ..EvalOutcome::accepted()
    }
}

/// Apply `runtime.mutations` to the logical tree (rename, mkdir, hardlink).
fn apply_logical_mutations(case: &JsonVal, tree: &mut BTreeMap<String, RecipeNode>) {
    let steps = case
        .get("runtime")
        .and_then(|r| r.get("mutations"))
        .and_then(JsonVal::as_arr)
        .unwrap_or(&[]);
    for step in steps {
        match str_field(step, "op") {
            "rename" => {
                let (from, to) = (str_field(step, "from"), str_field(step, "to"));
                assert!(
                    tree.contains_key(from) && !tree.contains_key(to),
                    "bad rename"
                );
                let prefix = format!("{from}/");
                let moved: Vec<String> = tree
                    .keys()
                    .filter(|k| *k == from || k.starts_with(&prefix))
                    .cloned()
                    .collect();
                for k in moved {
                    let mut node = tree.remove(&k).unwrap();
                    let new_key = format!("{to}{}", &k[from.len()..]);
                    node.path.clone_from(&new_key);
                    tree.insert(new_key, node);
                }
            }
            "mkdir" => {
                let path = str_field(step, "path").to_owned();
                assert!(!tree.contains_key(&path), "mkdir destination exists");
                tree.insert(
                    path.clone(),
                    RecipeNode {
                        path,
                        kind: "directory".to_owned(),
                        target: None,
                        outside_root: false,
                        byte_length: None,
                        identity: step.get("identity").cloned(),
                        mtime: step.get("mtime").cloned(),
                    },
                );
            }
            "hardlink" => {
                let target = str_field(step, "target");
                let path = str_field(step, "path").to_owned();
                let mut linked = tree[target].clone();
                assert_eq!(linked.kind, "regular_file", "hardlink target");
                linked.path.clone_from(&path);
                assert!(
                    tree.insert(path, linked).is_none(),
                    "hardlink destination exists"
                );
            }
            other => panic!("unknown mutation {other}"),
        }
    }
}

/// The `runtime.pre_open` request as an `open_regular` case on the same runtime.
fn pre_open_case(case: &JsonVal) -> Option<JsonVal> {
    let runtime = case.get("runtime")?;
    let pre = runtime.get("pre_open")?;
    let JsonVal::Obj(rt) = runtime else {
        panic!("runtime is not an object")
    };
    let rt: BTreeMap<String, JsonVal> = rt
        .iter()
        .filter(|(k, _)| *k != "pre_open" && *k != "mutations")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    Some(JsonVal::Obj(BTreeMap::from([
        (
            "id".to_owned(),
            JsonVal::Str(format!("{}:pre_open", str_field(case, "id"))),
        ),
        (
            "operation".to_owned(),
            JsonVal::Str("open_regular".to_owned()),
        ),
        ("profile".to_owned(), pre.get("profile").unwrap().clone()),
        ("name".to_owned(), pre.get("name").unwrap().clone()),
        ("recipe".to_owned(), JsonVal::Arr(Vec::new())),
        ("runtime".to_owned(), JsonVal::Obj(rt)),
    ])))
}

/// Run `case` in the logical model: its `pre_open`, its mutations, then the
/// operation, with the pre-open comparisons attached. Returns the outcome and
/// the tree as it stood before the operation.
fn evaluate_logical_stepwise(
    case: &JsonVal,
    tree: &mut BTreeMap<String, RecipeNode>,
) -> (EvalOutcome, BTreeMap<String, RecipeNode>) {
    let pre = pre_open_case(case).map(|pre_case| {
        let r = evaluate_logical_case(&pre_case, tree);
        assert_eq!(
            r.outcome,
            "accepted",
            "{}: pre_open refused",
            str_field(case, "id")
        );
        r
    });
    apply_logical_mutations(case, tree);
    let before = tree.clone();
    let mut actual = evaluate_logical_case(case, tree);
    if let Some(pre) = pre {
        if actual.outcome == "accepted" {
            actual.matches_pre_open_identity = Some(actual.identity == pre.identity);
            actual.matches_pre_open_parent_identity =
                Some(actual.parent_identity == pre.parent_identity);
        }
    }
    (actual, before)
}

/// The contract's `walk` over the recipe tree from the resolved start
/// directory, in the vendored interpreter's order: depth-first, children in
/// sorted order, each subtree walked as soon as its directory is recorded.
/// For each observed entry: name admission; for a directory to be descended,
/// the descent refusals (`replace_on_descent` swap, `no_xdev` mount crossing,
/// a mount whose filesystem type refuses `walk`, or `stat` for an identity
/// walk); the entry's own identity; only then the `max_entries` bound. A
/// directory at `max_depth` is pruned and nothing else is opened.
fn evaluate_logical_walk(
    case: &JsonVal,
    tree: &BTreeMap<String, RecipeNode>,
    resolved: &str,
    no_xdev: bool,
    fs_type: &FsTypePolicy,
) -> EvalOutcome {
    struct Walker<'a> {
        tree: &'a BTreeMap<String, RecipeNode>,
        fs_type: &'a FsTypePolicy,
        replaced: BTreeMap<String, String>,
        no_xdev: bool,
        include_identity: bool,
        max_entries: usize,
        max_depth: u32,
        entries: Vec<WalkRow>,
        identities: Vec<(Vec<String>, JsonVal)>,
        depth_pruned: bool,
    }

    fn split(p: &str) -> Vec<String> {
        if p.is_empty() {
            Vec::new()
        } else {
            p.split('/').map(str::to_owned).collect()
        }
    }

    impl Walker<'_> {
        /// Records one observed entry: its identity (an identity walk), then
        /// the bound.
        fn record(
            &mut self,
            key: &str,
            kind: &str,
            depth: u32,
            descent: &str,
        ) -> Result<(), Error> {
            if self.include_identity {
                // Every entry carries its own stat identity (a symlink's, a
                // mounted root's); one that cannot refuses the whole walk.
                let Some(id) = self.tree[key]
                    .identity
                    .as_ref()
                    .filter(|_| !self.fs_type.effective(key).contains("stat"))
                else {
                    return Err(fs_type_refusal_error());
                };
                self.identities.push((split(key), id.clone()));
            }
            self.entries
                .push((split(key), kind.to_owned(), depth, descent.to_owned()));
            if self.entries.len() > self.max_entries {
                return Err(Error::new(ErrorKind::BoundExceeded, "entry bound exceeded"));
            }
            Ok(())
        }

        /// The refusal met descending into directory `key`, if any:
        /// whatever the node is now decides it.
        fn descent_refusal(&self, key: &str) -> Option<Error> {
            let at = || split(key);
            match self.replaced.get(key).map(String::as_str) {
                Some("symlink") => {
                    return Some(
                        Error::policy_denied(PolicyReason::LinkRefused, "link")
                            .with_observed_path(at()),
                    )
                }
                Some("fifo") => {
                    return Some(
                        Error::policy_denied(PolicyReason::SpecialFile, "fifo")
                            .with_observed_path(at()),
                    )
                }
                Some(_) => {
                    return Some(
                        Error::new(ErrorKind::WrongType, "not a directory")
                            .with_observed_path(at()),
                    )
                }
                None => {}
            }
            if self.tree[key].kind != "mount_boundary" {
                return None;
            }
            if self.no_xdev {
                return Some(
                    Error::policy_denied(PolicyReason::CrossDevice, "mount boundary")
                        .with_observed_path(at()),
                );
            }
            // A mounted filesystem that refuses walk (or stat, for an
            // identity walk) refuses the whole walk, with no observed_path.
            if self.fs_type.mounts.get(key).is_some_and(|refused| {
                refused.contains("walk") || (self.include_identity && refused.contains("stat"))
            }) {
                return Some(Error::new(
                    ErrorKind::UnsupportedCapability,
                    "refused on the mounted filesystem type",
                ));
            }
            None
        }

        fn descend(&mut self, dir: &str, depth: u32) -> Result<(), Error> {
            let tree = self.tree;
            for (k, v) in tree.iter() {
                if k.is_empty() || parent_path(k) != dir || v.outside_root {
                    continue;
                }
                let entry_name = k.rsplit('/').next().unwrap();
                validate_observed_entry_name(entry_name)
                    .map_err(|e| e.with_observed_path(split(dir)))?;
                let kind = match v.kind.as_str() {
                    "mount_boundary" => "directory",
                    "fifo" => "other",
                    other => other,
                };
                if kind != "directory" {
                    self.record(k, kind, depth, "not_applicable")?;
                } else if depth == self.max_depth {
                    // Reading a pruned mount point's identity crosses into
                    // the mounted root.
                    if self.include_identity && self.no_xdev && v.kind == "mount_boundary" {
                        return Err(Error::policy_denied(
                            PolicyReason::CrossDevice,
                            "mount boundary",
                        )
                        .with_observed_path(split(k)));
                    }
                    self.depth_pruned = true;
                    self.record(k, kind, depth, "not_descended_depth_limit")?;
                } else {
                    if admitted_components(entry_name, Profile::NoLinks, false).is_err() {
                        return Err(Error::new(
                            ErrorKind::InvalidName,
                            "inadmissible directory name",
                        )
                        .with_observed_path(split(k)));
                    }
                    if let Some(e) = self.descent_refusal(k) {
                        return Err(e);
                    }
                    self.record(k, kind, depth, "descended")?;
                    self.descend(k, depth + 1)?;
                }
            }
            Ok(())
        }
    }

    if !is_dir_kind(&tree[resolved].kind) {
        return EvalOutcome::from_error(&Error::new(ErrorKind::WrongType, "not a directory"));
    }
    // An identity walk needs the capability and stat on the start's
    // filesystem; either missing refuses the whole walk before acting.
    let include_identity = match case.get("include_identity") {
        None => false,
        Some(v) => v.as_bool().expect("include_identity must be a boolean"),
    };
    // An unsupported identity walk was refused before resolution.
    if include_identity && fs_type.effective(resolved).contains("stat") {
        return fs_type_refusal();
    }
    let mut walker = Walker {
        tree,
        fs_type,
        replaced: case
            .get("runtime")
            .and_then(|r| r.get("replace_on_descent"))
            .and_then(JsonVal::as_arr)
            .unwrap_or(&[])
            .iter()
            .map(|n| {
                (
                    str_field(n, "path").to_owned(),
                    str_field(n, "kind").to_owned(),
                )
            })
            .collect(),
        no_xdev,
        include_identity,
        max_entries: case.get("max_entries").and_then(JsonVal::as_u64).unwrap() as usize,
        max_depth: case.get("max_depth").and_then(JsonVal::as_u64).unwrap() as u32,
        entries: Vec::new(),
        identities: Vec::new(),
        depth_pruned: false,
    };
    if let Err(e) = walker.descend(resolved, 1) {
        return EvalOutcome::from_error(&e);
    }
    EvalOutcome {
        resolved_path: Some(resolved.to_owned()),
        walk_entries: Some(walker.entries),
        walk_identities: Some(walker.identities),
        depth_pruned: Some(walker.depth_pruned),
        ..EvalOutcome::accepted()
    }
}

/// Every failed check for one job. A check names the grader stage that caught
/// the failure (`outcome`, `category`, `reason`, `byte_length`, `mutation`,
/// `entries`, `identity`, `same_object`, `resolved_path`, `preserves_nodes`,
/// `snapshot`), so a negative control can assert which check caught it.
#[derive(Debug)]
struct Grade {
    id: String,
    failures: Vec<(&'static str, String)>,
}

impl Grade {
    fn new(id: &str) -> Self {
        Self {
            id: id.to_owned(),
            failures: Vec::new(),
        }
    }

    fn fail(&mut self, check: &'static str, msg: impl Into<String>) {
        self.failures.push((check, msg.into()));
    }

    fn ok(&self) -> bool {
        self.failures.is_empty()
    }

    fn caught_by(&self, check: &str) -> bool {
        self.failures.iter().any(|(c, _)| *c == check)
    }
}

impl fmt::Display for Grade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:", self.id)?;
        for (check, msg) in &self.failures {
            write!(f, "\n  [{check}] {msg}")?;
        }
        Ok(())
    }
}

/// `read_dir` order is unspecified (F4): listings compare order-insensitively.
fn sorted_entries(entries: &[(String, String)]) -> Vec<(String, String)> {
    let mut out = entries.to_vec();
    out.sort();
    out
}

fn observed_path_of(v: &JsonVal) -> Vec<String> {
    v.as_arr()
        .expect("observed_path array")
        .iter()
        .map(|c| c.as_str().expect("observed name").to_owned())
        .collect()
}

/// `walk` entries compare as a multiset of `(observed_path, kind, depth,
/// descent)`: order is unspecified, duplicates are not hidden.
fn compare_walk(g: &mut Grade, exp: &JsonVal, actual: &EvalOutcome) {
    if let Some(exp_entries) = exp.get("entries").and_then(JsonVal::as_arr) {
        let mut want: Vec<WalkRow> = exp_entries
            .iter()
            .map(|e| {
                (
                    observed_path_of(e.get("observed_path").expect("walk entry observed_path")),
                    str_field(e, "kind").to_owned(),
                    e.get("depth").and_then(JsonVal::as_u64).expect("depth") as u32,
                    str_field(e, "descent").to_owned(),
                )
            })
            .collect();
        want.sort();
        let mut got = actual.walk_entries.clone();
        if let Some(v) = got.as_mut() {
            v.sort();
        }
        if got.as_ref() != Some(&want) {
            g.fail("entries", format!("{got:?}, want {want:?} (any order)"));
        }
        // Entry identities (`include_identity`) compare the same way; an
        // entry that states none must carry none.
        let ident_rows = |rows: Vec<(Vec<String>, &JsonVal)>| {
            let mut out: Vec<(Vec<String>, String)> = rows
                .into_iter()
                .map(|(p, id)| (p, format!("{id:?}")))
                .collect();
            out.sort();
            out
        };
        let want_ids = ident_rows(
            exp_entries
                .iter()
                .filter_map(|e| {
                    let id = e.get("identity")?;
                    Some((observed_path_of(e.get("observed_path").unwrap()), id))
                })
                .collect(),
        );
        let got_ids = ident_rows(
            actual
                .walk_identities
                .iter()
                .flatten()
                .map(|(p, id)| (p.clone(), id))
                .collect(),
        );
        if got_ids != want_ids {
            g.fail(
                "identity",
                format!("walk identities {got_ids:?}, want {want_ids:?} (any order)"),
            );
        }
    }
    if let Some(p) = exp.get("depth_pruned").and_then(JsonVal::as_bool) {
        if actual.depth_pruned != Some(p) {
            g.fail(
                "depth_pruned",
                format!("{:?}, want {p}", actual.depth_pruned),
            );
        }
    }
}

/// Check `actual` against `exp`. The logical model also compares
/// `resolved_path` and the symbolic identity literally; the native grader
/// checks both against the materialized tree instead.
fn compare_outcome(g: &mut Grade, exp: &JsonVal, actual: &EvalOutcome, logical: bool) {
    let exp_outcome = str_field(exp, "outcome");
    if actual.outcome != exp_outcome {
        g.fail(
            "outcome",
            format!(
                "outcome = {} ({:?}/{:?}), want {exp_outcome} ({:?}/{:?})",
                actual.outcome,
                actual.category,
                actual.reason,
                exp.get("category"),
                exp.get("reason")
            ),
        );
        return;
    }
    if let Some(cat) = exp.get("category").and_then(JsonVal::as_str) {
        if actual.category.as_deref() != Some(cat) {
            g.fail("category", format!("{:?}, want {cat}", actual.category));
        }
    }
    if let Some(reason) = exp.get("reason").and_then(JsonVal::as_str) {
        if actual.reason.as_deref() != Some(reason) {
            g.fail("reason", format!("{:?}, want {reason}", actual.reason));
        }
    }
    // A refused walk names its observation where the contract states one
    // (fsprims always attaches it), and never on the categories that must
    // omit it.
    if let Some(want) = exp.get("observed_path") {
        let want = observed_path_of(want);
        if actual.observed_path.as_ref() != Some(&want) {
            g.fail(
                "observed_path",
                format!("{:?}, want {want:?}", actual.observed_path),
            );
        }
    }
    if matches!(
        actual.category.as_deref(),
        Some("bound_exceeded" | "unsupported_capability")
    ) && actual.observed_path.is_some()
    {
        g.fail(
            "observed_path",
            format!(
                "{:?} carries observed_path {:?}",
                actual.category, actual.observed_path
            ),
        );
    }
    if logical {
        if let Some(rp) = exp.get("resolved_path").and_then(JsonVal::as_str) {
            if actual.resolved_path.as_deref() != Some(rp) {
                g.fail(
                    "resolved_path",
                    format!("{:?}, want {rp}", actual.resolved_path),
                );
            }
        }
        if let Some(exp_id) = exp.get("identity") {
            if actual.identity.as_ref() != Some(exp_id) {
                g.fail(
                    "identity",
                    format!("{:?}, want {exp_id:?}", actual.identity),
                );
            }
        }
        for (key, got) in [
            ("parent_identity", &actual.parent_identity),
            ("directory_identity", &actual.directory_identity),
        ] {
            if exp.get(key) != got.as_ref() {
                g.fail(key, format!("{got:?}, want {:?}", exp.get(key)));
            }
        }
    }
    if let Some(kind) = exp.get("kind").and_then(JsonVal::as_str) {
        if actual.kind.as_deref() != Some(kind) {
            g.fail("kind", format!("{:?}, want {kind}", actual.kind));
        }
    }
    if let Some(m) = exp.get("mtime") {
        if actual.mtime.as_ref() != Some(m) {
            g.fail("mtime", format!("{:?}, want {m:?}", actual.mtime));
        }
    }
    // A lookup or stat of anything but a regular file states no byte length.
    if exp_outcome == "accepted"
        && exp.get("byte_length").is_none()
        && actual.kind.is_some()
        && actual.byte_length.is_some()
    {
        g.fail(
            "byte_length",
            format!("{:?} reported for {:?}", actual.byte_length, actual.kind),
        );
    }
    for (key, got) in [
        (
            "matches_pre_open_identity",
            actual.matches_pre_open_identity,
        ),
        (
            "matches_pre_open_parent_identity",
            actual.matches_pre_open_parent_identity,
        ),
    ] {
        if let Some(want) = exp.get(key).and_then(JsonVal::as_bool) {
            if got != Some(want) {
                g.fail(key, format!("{got:?}, want {want}"));
            }
        }
    }
    if let Some(bl) = exp.get("byte_length").and_then(JsonVal::as_u64) {
        if actual.byte_length != Some(bl) {
            g.fail(
                "byte_length",
                format!("{:?}, want {bl}", actual.byte_length),
            );
        }
    }
    if let Some(m) = exp.get("mutation").and_then(JsonVal::as_str) {
        if actual.mutation.as_deref() != Some(m) {
            g.fail("mutation", format!("{:?}, want {m}", actual.mutation));
        }
    }
    let walk_shape = exp
        .get("entries")
        .and_then(JsonVal::as_arr)
        .is_some_and(|e| e.iter().any(|x| x.get("observed_path").is_some()))
        || actual.walk_entries.is_some();
    if walk_shape {
        compare_walk(g, exp, actual);
    } else if let Some(exp_entries) = exp.get("entries").and_then(JsonVal::as_arr) {
        let want: Vec<(String, String)> = exp_entries
            .iter()
            .map(|e| {
                (
                    str_field(e, "name").to_owned(),
                    str_field(e, "kind").to_owned(),
                )
            })
            .collect();
        let got = actual.entries.as_deref().map(sorted_entries);
        if got.as_ref() != Some(&sorted_entries(&want)) {
            g.fail(
                "entries",
                format!("{:?}, want {want:?} (any order)", actual.entries),
            );
        }
        // Metadata listings: every entry carries exactly its stated fields;
        // the native grader checks identities against the host instead.
        let with_meta = exp_entries.iter().any(|e| e.get("mtime").is_some());
        if with_meta || actual.entry_meta.is_some() {
            let want: BTreeMap<String, BTreeMap<String, JsonVal>> = exp_entries
                .iter()
                .map(|e| {
                    let fields = e
                        .as_obj()
                        .unwrap()
                        .iter()
                        .filter(|(k, _)| {
                            matches!(k.as_str(), "mtime" | "byte_length")
                                || (logical && k.as_str() == "identity")
                        })
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    (str_field(e, "name").to_owned(), fields)
                })
                .collect();
            let got = actual.entry_meta.as_ref().map(|m| {
                m.iter()
                    .map(|(name, fields)| {
                        let fields = fields
                            .iter()
                            .filter(|(k, _)| logical || k.as_str() != "identity")
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect::<BTreeMap<_, _>>();
                        (name.clone(), fields)
                    })
                    .collect::<BTreeMap<_, _>>()
            });
            if got.as_ref() != Some(&want) {
                g.fail("entry_metadata", format!("{got:?}, want {want:?}"));
            }
        }
    }
    if let Some(exp_same) = exp.get("same_object").and_then(JsonVal::as_bool) {
        if actual.same_object != Some(exp_same) {
            g.fail(
                "same_object",
                format!("{:?}, want {exp_same}", actual.same_object),
            );
        }
    }
}

/// Operations this release does not offer (`conformance/claims.json`
/// `operations`): their vendored cases are graded `not_claimed` and neither
/// modelled nor run.
const UNCLAIMED_OPS: [&str; 1] = ["write_atomic_exclusive"];

fn load_corpus() -> Vec<JsonVal> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../contract/crucible/schemas/filesystem-access/v0/cases.json");
    let raw = fs::read_to_string(&path).expect("read cases.json");
    let parsed = JsonParser::parse(&raw).expect("parse cases.json strictly");
    let cases = parsed
        .get("cases")
        .and_then(JsonVal::as_arr)
        .expect("cases array")
        .to_vec();
    assert!(!cases.is_empty(), "cases.json must not be empty");
    cases
}

#[test]
fn conformance_logical_corpus() {
    let cases = load_corpus();
    let mut ids = BTreeSet::new();
    for case in &cases {
        let id = str_field(case, "id");
        assert!(ids.insert(id.to_owned()), "duplicate case id {id}");
        if UNCLAIMED_OPS.contains(&str_field(case, "operation")) {
            continue;
        }
        let mut state = build_recipe_tree(case);
        let (actual, before) = evaluate_logical_stepwise(case, &mut state);
        let mut g = Grade::new(id);
        compare_outcome(&mut g, case.get("expected").unwrap(), &actual, true);
        assert!(g.ok(), "{g}");

        let op = str_field(case, "operation");
        let exp = case.get("expected").unwrap();
        let mutating = op == "create_exclusive"
            && (actual.outcome == "accepted"
                || actual.category.as_deref() == Some("unknown_mutation_outcome"));
        if !mutating || exp.get("preserves_nodes").is_some() {
            assert_eq!(state, before, "{id}: unexpected mutation before refusal");
        }
        if let Some(preserved) = exp.get("preserves_nodes").and_then(JsonVal::as_arr) {
            for p in preserved {
                let p_str = p.as_str().unwrap();
                assert!(
                    state.contains_key(p_str),
                    "{id}: missing preserved node {p_str}"
                );
            }
        }
    }
}

/// Variants of vendored cases that pin model branches the corpus alone
/// does not separate (the interpreter's own controls, plus one for an
/// unsupported identity walk whose entries all carry identities).
#[test]
fn logical_fs_type_and_identity_controls() {
    let cases = load_corpus();
    let case = |id: &str| -> JsonVal {
        cases
            .iter()
            .find(|c| str_field(c, "id") == id)
            .unwrap_or_else(|| panic!("no vendored case {id}"))
            .clone()
    };
    let refused = JsonVal::Obj(BTreeMap::from([
        ("outcome".to_owned(), JsonVal::Str("refused".to_owned())),
        (
            "category".to_owned(),
            JsonVal::Str("unsupported_capability".to_owned()),
        ),
    ]));
    let check = |label: &str, variant: &JsonVal| {
        let mut state = build_recipe_tree(variant);
        let before = state.clone();
        let actual = evaluate_logical_case(variant, &mut state);
        let mut g = Grade::new(label);
        compare_outcome(&mut g, variant.get("expected").unwrap(), &actual, true);
        assert!(g.ok(), "{g}");
        assert_eq!(state, before, "{label}: unexpected mutation");
    };

    // Unsupported identity walk refuses up front even when every entry has
    // an identity to report.
    let nested = case("walk-identity-opt-in-nested");
    let runtime = set_field(
        nested.get("runtime").unwrap(),
        "walk_entry_identity_supported",
        JsonVal::Bool(false),
    );
    let unsupported = set_field(&set_field(&nested, "runtime", runtime), "expected", refused);
    check("identity-walk-unsupported-with-identities", &unsupported);

    // An identity walk pruned at the identity-refused mount still refuses.
    let pruned = set_field(
        &case("walk-identity-traversed-mount-refuses-whole-walk"),
        "max_depth",
        JsonVal::Int(1),
    );
    check("identity-walk-pruned-at-refused-mount", &pruned);

    // A walk rooted inside a walk-refused mount refuses before enumerating.
    let rooted = set_field(
        &case("fs-type-walk-traversed-mount-refuses-whole-walk"),
        "name",
        JsonVal::Str("a/mnt".to_owned()),
    );
    check("walk-rooted-in-refused-mount", &rooted);

    // Walk refusal precedence, derived from the vendored interpreter: each
    // expectation below is what its `resolve()` returns for the variant.
    // Admission, descent and identity refusals win over the entry bound, a
    // refused mount refuses when observed, and descent refusals win over the
    // entry's own identity.
    let parse = |raw: &str| JsonParser::parse(raw).expect("control JSON");
    let with = |base: &JsonVal, edits: &[(&str, &str)]| -> JsonVal {
        edits
            .iter()
            .fold(base.clone(), |c, (k, v)| set_field(&c, k, parse(v)))
    };
    let unsupported = r#"{"outcome":"refused","category":"unsupported_capability"}"#;
    let fs_walk = case("fs-type-walk-traversed-mount-refuses-whole-walk");
    let walk_mount = r#"{"mount_fs_refused_ops":[{"path":"a/mnt","refused_ops":["walk"]}]}"#;
    let id_mount = case("walk-identity-traversed-mount-refuses-whole-walk");
    let replaced = case("walk-dir-replaced-by-link");
    let derived: Vec<(&str, JsonVal)> = vec![
        (
            "fs-type-walk-mount-max-entries-0",
            with(&fs_walk, &[("max_entries", "0"), ("expected", unsupported)]),
        ),
        (
            "fs-type-walk-mount-max-entries-1",
            with(&fs_walk, &[("max_entries", "1"), ("expected", unsupported)]),
        ),
        (
            "refused-mount-after-files-at-bound",
            parse(&format!(
                r#"{{"id":"b","operation":"walk","profile":"no-links/v0","name":"a",
                "max_entries":2,"max_depth":4,"runtime":{walk_mount},
                "recipe":[{{"path":"a","kind":"directory"}},
                {{"path":"a/a1","kind":"regular_file","byte_length":1}},
                {{"path":"a/a2","kind":"regular_file","byte_length":1}},
                {{"path":"a/mnt","kind":"mount_boundary"}},
                {{"path":"a/mnt/x","kind":"regular_file","byte_length":1}}],
                "expected":{unsupported}}}"#
            )),
        ),
        (
            "refused-mount-before-sibling-at-bound",
            parse(&format!(
                r#"{{"id":"b2","operation":"walk","profile":"no-links/v0","name":"a",
                "max_entries":1,"max_depth":4,"runtime":{walk_mount},
                "recipe":[{{"path":"a","kind":"directory"}},
                {{"path":"a/mnt","kind":"mount_boundary"}},
                {{"path":"a/mnt/x","kind":"regular_file","byte_length":1}},
                {{"path":"a/z","kind":"regular_file","byte_length":1}}],
                "expected":{unsupported}}}"#
            )),
        ),
        (
            // Depth-first across levels: the refused mount under `a/b` is
            // observed before the siblings `a/c` and `a/d` would exceed the
            // bound; listing all of `a` before descending would not.
            "refused-mount-in-subdir-before-siblings-at-bound",
            parse(&format!(
                r#"{{"id":"b3","operation":"walk","profile":"no-links/v0","name":"a",
                "max_entries":2,"max_depth":4,
                "runtime":{{"mount_fs_refused_ops":[{{"path":"a/b/mnt","refused_ops":["walk"]}}]}},
                "recipe":[{{"path":"a","kind":"directory"}},
                {{"path":"a/b","kind":"directory"}},
                {{"path":"a/b/mnt","kind":"mount_boundary"}},
                {{"path":"a/c","kind":"regular_file","byte_length":1}},
                {{"path":"a/d","kind":"regular_file","byte_length":1}}],
                "expected":{unsupported}}}"#
            )),
        ),
        (
            "missing-entry-identity-at-bound",
            parse(&format!(
                r#"{{"id":"c","operation":"walk","profile":"no-links/v0","name":"a",
                "max_entries":1,"max_depth":2,"include_identity":true,
                "runtime":{{"walk_entry_identity_supported":true}},
                "recipe":[{{"path":"a","kind":"directory"}},
                {{"path":"a/f1","kind":"regular_file","byte_length":1,
                  "identity":{{"kind":"unix","device":"10","inode":"1"}}}},
                {{"path":"a/f2","kind":"regular_file","byte_length":1}}],
                "expected":{unsupported}}}"#
            )),
        ),
        (
            "reserved-dir-descent-max-entries-0",
            with(
                &case("walk-refuses-reserved-dir-descent"),
                &[
                    ("max_entries", "0"),
                    (
                        "expected",
                        r#"{"outcome":"refused","category":"invalid_name","observed_path":["a","CON"]}"#,
                    ),
                ],
            ),
        ),
        (
            "identity-mount-no-xdev-cross-device-first",
            with(
                &id_mount,
                &[
                    ("request", r#"{"no_xdev":true}"#),
                    (
                        "runtime",
                        r#"{"walk_entry_identity_supported":true,"no_xdev_available":true,
                        "mount_fs_refused_ops":[{"path":"a/mnt","refused_ops":["stat"]}]}"#,
                    ),
                    (
                        "expected",
                        r#"{"outcome":"refused","category":"policy_denied",
                        "reason":"cross_device","observed_path":["a","mnt"]}"#,
                    ),
                ],
            ),
        ),
        (
            "identity-walk-empty-start-refuses-stat",
            parse(&format!(
                r#"{{"id":"f","operation":"walk","profile":"no-links/v0","name":"a",
                "max_entries":4,"max_depth":2,"include_identity":true,
                "runtime":{{"walk_entry_identity_supported":true,"root_fs_refused_ops":["stat"]}},
                "recipe":[{{"path":"a","kind":"directory"}}],
                "expected":{unsupported}}}"#
            )),
        ),
        (
            "identity-walk-replaced-dir-keeps-link-refusal",
            with(
                &replaced,
                &[
                    ("include_identity", "true"),
                    (
                        "runtime",
                        r#"{"walk_entry_identity_supported":true,"replace_on_descent":
                        [{"path":"a/sub","kind":"symlink","target":"../../outside"}]}"#,
                    ),
                    (
                        "expected",
                        r#"{"outcome":"refused","category":"policy_denied",
                        "reason":"link_refused","observed_path":["a","sub"]}"#,
                    ),
                ],
            ),
        ),
    ];
    let mut ran = 0;
    for (label, variant) in &derived {
        check(label, variant);
        ran += 1;
    }
    assert_eq!(ran, 10, "every derived walk-precedence control must run");
}

/// The logical walk comparison catches a wrong, missing or unrequested entry
/// identity.
#[test]
fn negative_control_logical_walk_identity() {
    let cases = load_corpus();
    let case = |id: &str| -> JsonVal {
        cases
            .iter()
            .find(|c| str_field(c, "id") == id)
            .unwrap_or_else(|| panic!("no vendored case {id}"))
            .clone()
    };
    let grade = |case: &JsonVal, tamper: &dyn Fn(&mut EvalOutcome)| -> Grade {
        let mut state = build_recipe_tree(case);
        let mut actual = evaluate_logical_case(case, &mut state);
        let mut g = Grade::new(str_field(case, "id"));
        compare_outcome(&mut g, case.get("expected").unwrap(), &actual, true);
        assert!(g.ok(), "untampered: {g}");
        tamper(&mut actual);
        let mut g = Grade::new(str_field(case, "id"));
        compare_outcome(&mut g, case.get("expected").unwrap(), &actual, true);
        g
    };
    let nested_id = case("walk-identity-opt-in-nested");
    let wrong_id: &dyn Fn(&mut EvalOutcome) = &|a| {
        let ids = a.walk_identities.as_mut().unwrap();
        assert!(!ids.is_empty());
        ids[0].1 = JsonVal::Str("wrong".to_owned());
    };
    let dropped_id: &dyn Fn(&mut EvalOutcome) = &|a| {
        a.walk_identities.as_mut().unwrap().pop().unwrap();
    };
    let leaked_id: &dyn Fn(&mut EvalOutcome) = &|a| {
        let path = a.walk_entries.as_ref().unwrap()[0].0.clone();
        a.walk_identities
            .get_or_insert_with(Vec::new)
            .push((path, JsonVal::Str("leaked".to_owned())));
    };
    type Tamper<'a> = &'a dyn Fn(&mut EvalOutcome);
    let controls: [(&str, JsonVal, Tamper); 3] = [
        ("wrong_identity", nested_id.clone(), wrong_id),
        ("dropped_identity", nested_id, dropped_id),
        ("unrequested_identity", case("walk-nested-tree"), leaked_id),
    ];
    for (name, case, tamper) in controls {
        let g = grade(&case, tamper);
        assert!(g.caught_by("identity"), "{name} was not caught: {g}");
    }
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let safe_label: String = label
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        // Claim a fresh directory exclusively; never adopt (and later
        // erase) one that already exists.
        loop {
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "fsprims-conf-{safe_label}-{}-{nanos}-{seq}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self { path },
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => panic!("create {}: {e}", path.display()),
            }
        }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

// Reasons a job is not executed natively. These are the only native skips.
const SKIP_FAULT_INJECTION: &str =
    "no post-create fault injection seam is reachable from integration tests";
const SKIP_UNMAPPED_REF: &str = "open_root takes a path; resolving a root_ref binding is the caller's, so an unmapped reference has no native form";
const SKIP_FIFO_WINDOWS: &str = "Windows has no FIFOs";
const SKIP_WINDOWS_HELD_DESCENDANT_RENAME: &str = "Windows refuses to rename a directory while a file under it is open, whatever the share mode, so a pre_open handle cannot be held across a rename of its ancestor; the runner confirms the host refuses that rename";
const SKIP_NUL_LINK_TARGET: &str = "a symbolic link target cannot contain NUL";
const SKIP_WALK_REPLACE: &str = "replacing a directory between its observation and its descent needs a hook inside walk; the unit test walk_descent_into_replaced_directory_is_refused covers it";
const SKIP_CLOSED_HANDLE: &str = "a HeldFile closes only when dropped or consumed, so a closed handle cannot be passed to same_object or stat";
const SKIP_FS_TYPE_INJECTION: &str = "a filesystem-type refusal needs a filesystem of that type; the fsprims-root fstype_policy tests and the filesystem-type fault-seam unit tests cover it natively";
const SKIP_OBSERVATION_UNAVAILABLE: &str = "a real local directory always exposes its handle identity, so an absent observed identity is a logical-evaluator control; fsprims has no unavailable-identity fault seam";
const SKIP_METADATA_DECLARED_UNSUPPORTED: &str = "the case declares read_dir entry metadata unsupported, but fsprims supports it on this host, so the refusal is a logical-evaluator control";
const SKIP_NO_WALK_IDENTITY: &str =
    "the API offers no walk entry identity, so no native request can ask for it";

fn root_binding(case: &JsonVal) -> Option<&JsonVal> {
    let root_ref = case
        .get("access_request")?
        .get("root_ref")
        .and_then(JsonVal::as_str)?;
    case.get("runtime")?
        .get("root_bindings")
        .and_then(JsonVal::as_arr)?
        .iter()
        .find(|b| b.get("ref").and_then(JsonVal::as_str) == Some(root_ref))
}

fn live_handle_refs(case: &JsonVal) -> BTreeSet<&str> {
    case.get("runtime")
        .and_then(|r| r.get("live_handles"))
        .and_then(JsonVal::as_arr)
        .unwrap_or(&[])
        .iter()
        .map(|h| str_field(h, "handle"))
        .collect()
}

/// Why `case` cannot be executed natively on this host, if it cannot. A
/// `mount_boundary` materializes as a plain directory and every `no_xdev`
/// request is refused before resolution, so those recipes run.
fn native_skip_reason(case: &JsonVal) -> Option<&'static str> {
    let non_empty =
        |v: Option<&JsonVal>| v.and_then(JsonVal::as_arr).is_some_and(|a| !a.is_empty());
    if case.get("runtime").is_some_and(|r| {
        non_empty(r.get("root_fs_refused_ops")) || non_empty(r.get("mount_fs_refused_ops"))
    }) {
        return Some(SKIP_FS_TYPE_INJECTION);
    }
    if str_field(case, "operation") == "walk"
        && case.get("include_identity").and_then(JsonVal::as_bool) == Some(true)
    {
        return Some(SKIP_NO_WALK_IDENTITY);
    }
    if case
        .get("runtime")
        .and_then(|r| r.get("fault_after_create"))
        .and_then(JsonVal::as_bool)
        .unwrap_or(false)
    {
        return Some(SKIP_FAULT_INJECTION);
    }
    if case
        .get("runtime")
        .and_then(|r| r.get("replace_on_descent"))
        .is_some()
    {
        return Some(SKIP_WALK_REPLACE);
    }
    let op = str_field(case, "operation");
    if op == "open_root" && root_binding(case).is_none() {
        return Some(SKIP_UNMAPPED_REF);
    }
    let tree = build_recipe_tree(case);
    if op == "open_root" {
        let binding = root_binding(case).unwrap();
        let req = case.get("access_request").unwrap();
        if req.get("expected_identity").is_some()
            && binding.get("identity").is_none()
            && tree.contains_key(str_field(binding, "path"))
        {
            return Some(SKIP_OBSERVATION_UNAVAILABLE);
        }
    }
    if op == "read_dir" {
        if case.get("expected_directory_identity").is_some()
            && tree
                .get(str_field(case, "name"))
                .is_some_and(|n| n.identity.is_none())
        {
            return Some(SKIP_OBSERVATION_UNAVAILABLE);
        }
        if case.get("metadata").and_then(JsonVal::as_bool) == Some(true)
            && case
                .get("runtime")
                .and_then(|r| r.get("read_dir_entry_metadata_supported"))
                .and_then(JsonVal::as_bool)
                != Some(true)
        {
            return Some(SKIP_METADATA_DECLARED_UNSUPPORTED);
        }
    }
    if op == "stat" || op == "same_object" {
        let live = live_handle_refs(case);
        let req = case.get("access_request").unwrap();
        for key in ["handle", "left_handle", "right_handle"] {
            if let Some(r) = req.get(key).and_then(JsonVal::as_str) {
                if !live.contains(r) {
                    return Some(SKIP_CLOSED_HANDLE);
                }
            }
        }
    }
    if cfg!(windows)
        && held_descendant_rename(case).is_some()
        && host_refuses_held_descendant_rename(case)
    {
        return Some(SKIP_WINDOWS_HELD_DESCENDANT_RENAME);
    }
    for raw in case.get("recipe").and_then(JsonVal::as_arr).unwrap_or(&[]) {
        let kind = str_field(raw, "kind");
        if kind == "fifo" && cfg!(windows) {
            return Some(SKIP_FIFO_WINDOWS);
        }
        if kind == "symlink" && str_field(raw, "target").contains('\0') {
            return Some(SKIP_NUL_LINK_TARGET);
        }
    }
    None
}

/// The first `runtime.mutations` rename whose source is a proper ancestor
/// directory of the case's `runtime.pre_open` object, as `(from, to)`.
fn held_descendant_rename(case: &JsonVal) -> Option<(String, String)> {
    let runtime = case.get("runtime")?;
    let held = str_field(runtime.get("pre_open")?, "name");
    runtime
        .get("mutations")
        .and_then(JsonVal::as_arr)
        .unwrap_or(&[])
        .iter()
        .filter(|m| str_field(m, "op") == "rename")
        .map(|m| {
            (
                str_field(m, "from").to_owned(),
                str_field(m, "to").to_owned(),
            )
        })
        .find(|(from, _)| held.starts_with(&format!("{from}/")))
}

/// Whether this host refuses the case's ancestor rename while its
/// `pre_open` handle is held (filesystem-access.md: the runner attempts the
/// rename, and runs the case natively if it succeeds). Only an access-denied
/// refusal counts; any other failure is a runner fault.
fn host_refuses_held_descendant_rename(case: &JsonVal) -> bool {
    let id = str_field(case, "id");
    let (from, to) = held_descendant_rename(case).expect("an ancestor rename");
    let guard = TempDirGuard::new(id);
    let root_dir = materialize_recipe(case, &guard.path);
    let root = Root::open(&root_dir).expect("open root_dir");
    let pre = case.get("runtime").and_then(|r| r.get("pre_open")).unwrap();
    let held = root
        .open_regular(
            parse_profile(str_field(pre, "profile")),
            str_field(pre, "name"),
        )
        .unwrap_or_else(|e| panic!("{id}: pre_open: {e}"));
    let refused = match fs::rename(root_dir.join(&from), root_dir.join(&to)) {
        Ok(()) => false,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => true,
        Err(e) => panic!("{id}: ancestor rename failed for another reason: {e}"),
    };
    drop(held);
    refused
}

/// The exact set of claimed vendored jobs (`<grade>/<case id>`) not executed
/// natively on this OS, with the reason for each.
fn expected_claim_skips() -> BTreeMap<String, &'static str> {
    let unix: &[(&str, &str)] = &[
        ("as_vendored/malformed-link-target", SKIP_NUL_LINK_TARGET),
        ("as_vendored/create-unknown-mutation", SKIP_FAULT_INJECTION),
        ("as_vendored/root-unmapped-reference", SKIP_UNMAPPED_REF),
        ("as_vendored/root-unmapped-no-xdev", SKIP_UNMAPPED_REF),
        ("as_vendored/root-unmapped-concurrent", SKIP_UNMAPPED_REF),
        (
            "as_vendored/same-object-reopened-refused",
            SKIP_CLOSED_HANDLE,
        ),
        ("as_vendored/walk-dir-replaced-by-link", SKIP_WALK_REPLACE),
        (
            "as_vendored/fs-type-root-unrecognized-refuses-open-read",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/fs-type-identity-refused-stat",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/fs-type-create-refused-preserves-tree",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/fs-type-walk-traversed-mount-refuses-whole-walk",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/fs-type-plain-walk-across-identity-refused-mount",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/fs-type-expected-identity-open-root-refused",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/fs-type-create-in-refused-mount-preserves-tree",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/walk-identity-traversed-mount-refuses-whole-walk",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/walk-identity-unsupported-refuses-whole-walk",
            SKIP_NO_WALK_IDENTITY,
        ),
        ("refused/walk-identity-opt-in-nested", SKIP_NO_WALK_IDENTITY),
        (
            "refused/walk-identity-cross-mount-reports-mounted-root",
            SKIP_NO_WALK_IDENTITY,
        ),
        (
            "as_vendored/root-expected-identity-observation-unavailable",
            SKIP_OBSERVATION_UNAVAILABLE,
        ),
        (
            "as_vendored/read-dir-expected-identity-observation-unavailable",
            SKIP_OBSERVATION_UNAVAILABLE,
        ),
        (
            "as_vendored/read-dir-metadata-unsupported-refuses-whole-listing",
            SKIP_METADATA_DECLARED_UNSUPPORTED,
        ),
        (
            "as_vendored/open-regular-fs-type-stat-refused",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/read-dir-metadata-mount-stat-refused",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/open-regular-stat-refused-precedes-leaf-probe",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/open-regular-submount-overrides-root-refusal",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/walk-identity-unsupported-on-identity-complete-tree",
            SKIP_NO_WALK_IDENTITY,
        ),
        (
            "refused/walk-identity-supported-on-identity-complete-tree",
            SKIP_NO_WALK_IDENTITY,
        ),
        (
            "as_vendored/walk-identity-unsupported-precedes-missing-start",
            SKIP_NO_WALK_IDENTITY,
        ),
        (
            "refused/walk-identity-pruned-mount-no-xdev-refused",
            SKIP_NO_WALK_IDENTITY,
        ),
    ];
    let windows: &[(&str, &str)] = &[
        ("as_vendored/malformed-link-target", SKIP_NUL_LINK_TARGET),
        ("as_vendored/create-unknown-mutation", SKIP_FAULT_INJECTION),
        ("as_vendored/root-unmapped-reference", SKIP_UNMAPPED_REF),
        ("as_vendored/root-unmapped-no-xdev", SKIP_UNMAPPED_REF),
        ("as_vendored/root-unmapped-concurrent", SKIP_UNMAPPED_REF),
        (
            "as_vendored/same-object-reopened-refused",
            SKIP_CLOSED_HANDLE,
        ),
        (
            "as_vendored/lookup-parent-swap-hardlink-detected",
            SKIP_WINDOWS_HELD_DESCENDANT_RENAME,
        ),
        (
            "as_vendored/lookup-parent-renamed-old-name-not-found",
            SKIP_WINDOWS_HELD_DESCENDANT_RENAME,
        ),
        (
            "as_vendored/lookup-parent-renamed-new-name-reports-parent",
            SKIP_WINDOWS_HELD_DESCENDANT_RENAME,
        ),
        ("as_vendored/fifo-root", SKIP_FIFO_WINDOWS),
        ("as_vendored/fifo-leaf-containment", SKIP_FIFO_WINDOWS),
        ("as_vendored/fifo-component", SKIP_FIFO_WINDOWS),
        ("as_vendored/read-dir-observes-fifo", SKIP_FIFO_WINDOWS),
        ("as_vendored/walk-dir-replaced-by-link", SKIP_WALK_REPLACE),
        ("as_vendored/walk-observes-fifo", SKIP_FIFO_WINDOWS),
        ("as_vendored/open-handle-fifo-refused", SKIP_FIFO_WINDOWS),
        (
            "as_vendored/lookup-final-fifo-observed-as-other",
            SKIP_FIFO_WINDOWS,
        ),
        (
            "as_vendored/fs-type-root-unrecognized-refuses-open-read",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/fs-type-identity-refused-stat",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/fs-type-create-refused-preserves-tree",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/fs-type-walk-traversed-mount-refuses-whole-walk",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/fs-type-plain-walk-across-identity-refused-mount",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/fs-type-expected-identity-open-root-refused",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/fs-type-create-in-refused-mount-preserves-tree",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/walk-identity-traversed-mount-refuses-whole-walk",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/walk-identity-unsupported-refuses-whole-walk",
            SKIP_NO_WALK_IDENTITY,
        ),
        ("refused/walk-identity-opt-in-nested", SKIP_NO_WALK_IDENTITY),
        (
            "refused/walk-identity-cross-mount-reports-mounted-root",
            SKIP_NO_WALK_IDENTITY,
        ),
        (
            "as_vendored/root-expected-identity-observation-unavailable",
            SKIP_OBSERVATION_UNAVAILABLE,
        ),
        (
            "as_vendored/read-dir-expected-identity-observation-unavailable",
            SKIP_OBSERVATION_UNAVAILABLE,
        ),
        (
            "as_vendored/read-dir-metadata-unsupported-refuses-whole-listing",
            SKIP_METADATA_DECLARED_UNSUPPORTED,
        ),
        (
            "as_vendored/open-regular-fs-type-stat-refused",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/read-dir-metadata-mount-stat-refused",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/open-regular-stat-refused-precedes-leaf-probe",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/open-regular-submount-overrides-root-refusal",
            SKIP_FS_TYPE_INJECTION,
        ),
        (
            "as_vendored/walk-identity-unsupported-on-identity-complete-tree",
            SKIP_NO_WALK_IDENTITY,
        ),
        (
            "refused/walk-identity-supported-on-identity-complete-tree",
            SKIP_NO_WALK_IDENTITY,
        ),
        (
            "as_vendored/walk-identity-unsupported-precedes-missing-start",
            SKIP_NO_WALK_IDENTITY,
        ),
        (
            "refused/walk-identity-pruned-mount-no-xdev-refused",
            SKIP_NO_WALK_IDENTITY,
        ),
    ];
    let set = match std::env::consts::OS {
        "macos" | "linux" => unix,
        "windows" => windows,
        other => panic!("no expected native skip set for {other}"),
    };
    set.iter().map(|(k, r)| ((*k).to_owned(), *r)).collect()
}

/// What a regular-file recipe node materializes to: its stated `byte_length`
/// of `x`, or else a non-empty text unique to its path. No expectation depends
/// on the length of a file whose recipe omits `byte_length`
/// (`fixture_contents_leave_expectations_intact`), so distinct contents let
/// the grader tell objects apart and make truncation or overwrite visible.
fn fixture_contents(raw: &JsonVal) -> Vec<u8> {
    match raw.get("byte_length").and_then(JsonVal::as_u64) {
        Some(len) => vec![b'x'; len as usize],
        None => format!("fsprims fixture {}\n", str_field(raw, "path")).into_bytes(),
    }
}

#[test]
fn fixture_contents_leave_expectations_intact() {
    let vectors = load_conformance_json("vectors.json");
    let mut cases = load_corpus();
    cases.extend_from_slice(vectors.get("cases").and_then(JsonVal::as_arr).unwrap());
    for case in &cases {
        let exp = case.get("expected").unwrap();
        if case.get("max_bytes").is_none() && exp.get("byte_length").is_none() {
            continue;
        }
        for raw in case.get("recipe").and_then(JsonVal::as_arr).unwrap_or(&[]) {
            assert!(
                str_field(raw, "kind") != "regular_file" || raw.get("byte_length").is_some(),
                "{}: {} omits byte_length but the case depends on file length",
                str_field(case, "id"),
                str_field(raw, "path")
            );
        }
    }
}

fn create_symlink_any(target: &str, link_path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link_path)
    }
    #[cfg(windows)]
    {
        // A Windows link is typed when it is made: a directory link if its
        // target is a directory by then, else a file link.
        let target = target.replace('/', "\\");
        let resolved = link_path
            .parent()
            .map_or_else(|| PathBuf::from(&target), |p| p.join(&target));
        if fs::metadata(&resolved).is_ok_and(|m| m.is_dir()) {
            std::os::windows::fs::symlink_dir(target, link_path)
        } else {
            std::os::windows::fs::symlink_file(target, link_path)
        }
    }
}

/// Materialize recipe nodes, links last. On Windows a link is made once its
/// target exists where it can (so a chain of links to a directory is all
/// directory links); links whose targets never appear are made last.
fn materialize_all<'a>(nodes: &'a [JsonVal], base_of: impl Fn(&JsonVal) -> &'a Path) {
    let mut pending: Vec<&JsonVal> = Vec::new();
    for raw in nodes {
        if str_field(raw, "kind") == "symlink" {
            pending.push(raw);
        } else {
            materialize_node(base_of(raw), raw);
        }
    }
    let target_exists = |raw: &JsonVal| {
        let full = base_of(raw).join(str_field(raw, "path"));
        let target = str_field(raw, "target").replace('/', std::path::MAIN_SEPARATOR_STR);
        full.parent()
            .is_some_and(|p| fs::metadata(p.join(target)).is_ok())
    };
    while !pending.is_empty() {
        let (mut batch, mut rest): (Vec<&JsonVal>, Vec<&JsonVal>) = pending
            .iter()
            .partition(|raw| cfg!(not(windows)) || target_exists(raw));
        if batch.is_empty() {
            std::mem::swap(&mut batch, &mut rest);
        }
        for raw in batch {
            materialize_node(base_of(raw), raw);
        }
        pending = rest;
    }
}

fn materialize_node(base: &Path, raw: &JsonVal) {
    let rel = str_field(raw, "path");
    let kind = str_field(raw, "kind");
    let full = base.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    match kind {
        "directory" | "mount_boundary" => {
            fs::create_dir_all(&full).unwrap();
        }
        "regular_file" => {
            fs::write(&full, fixture_contents(raw)).unwrap();
        }
        "symlink" => {
            create_symlink_any(str_field(raw, "target"), &full).unwrap();
        }
        "fifo" => {
            #[cfg(unix)]
            {
                let status = Command::new("mkfifo")
                    .arg(&full)
                    .status()
                    .expect("invoke mkfifo");
                assert!(status.success(), "mkfifo failed for {}", full.display());
            }
            #[cfg(windows)]
            panic!("FIFO recipe reached materialization on Windows");
        }
        other => panic!("unexpected node kind {other}"),
    }
}

/// Build the recipe with the root at `work/root` and outside-root nodes under `work`.
fn materialize_recipe(case: &JsonVal, work: &Path) -> PathBuf {
    let root_dir = work.join("root");
    fs::create_dir_all(&root_dir).unwrap();
    let tree = build_recipe_tree(case);
    let nodes = case.get("recipe").and_then(JsonVal::as_arr).unwrap_or(&[]);
    materialize_all(nodes, |raw| {
        if tree[str_field(raw, "path")].outside_root {
            work
        } else {
            &root_dir
        }
    });
    root_dir
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SnapNode {
    kind: &'static str,
    size: u64,
    content: Vec<u8>,
    target: Option<String>,
}

type Snapshot = BTreeMap<String, SnapNode>;

/// Every node under `dir`, without following links: relative path -> (kind,
/// size, content, link target). It covers the root and outside-root nodes alike.
fn snapshot_tree(dir: &Path) -> Snapshot {
    fn walk(base: &Path, dir: &Path, out: &mut Snapshot) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            let ft = meta.file_type();
            let rel = path
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let node = if ft.is_symlink() {
                SnapNode {
                    kind: "symlink",
                    size: 0,
                    content: Vec::new(),
                    target: Some(fs::read_link(&path).unwrap().to_string_lossy().into_owned()),
                }
            } else if ft.is_dir() {
                SnapNode {
                    kind: "directory",
                    size: 0,
                    content: Vec::new(),
                    target: None,
                }
            } else if ft.is_file() {
                SnapNode {
                    kind: "regular_file",
                    size: meta.len(),
                    content: fs::read(&path).unwrap(),
                    target: None,
                }
            } else {
                SnapNode {
                    kind: "other",
                    size: 0,
                    content: Vec::new(),
                    target: None,
                }
            };
            out.insert(rel, node);
            if ft.is_dir() {
                walk(base, &path, out);
            }
        }
    }
    let mut out = Snapshot::new();
    walk(dir, dir, &mut out);
    out
}

/// Fail the snapshot check unless `after` is `before` plus exactly `added`.
fn compare_snapshots(g: &mut Grade, before: &Snapshot, after: &Snapshot, added: &Snapshot) {
    let mut want = before.clone();
    for (k, v) in added {
        if want.insert(k.clone(), v.clone()).is_some() {
            g.fail("snapshot", format!("{k} existed before the operation"));
        }
    }
    if *after == want {
        return;
    }
    let keys: BTreeSet<&String> = want.keys().chain(after.keys()).collect();
    let mut diffs = Vec::new();
    for k in keys {
        match (want.get(k), after.get(k)) {
            (Some(w), None) => diffs.push(format!("missing {k} (want {w:?})")),
            (None, Some(a)) => diffs.push(format!("unexpected {k} = {a:?}")),
            (Some(w), Some(a)) if w != a => diffs.push(format!("changed {k}: {a:?}, want {w:?}")),
            _ => {}
        }
    }
    g.fail(
        "snapshot",
        format!("materialized tree changed: {}", diffs.join("; ")),
    );
}

/// Identity of the object at `p` observed without going through fsprims and
/// without following a link: lstat device and inode on Unix; on Windows the
/// `FileIdInfo` of an attribute-only open with `FILE_FLAG_OPEN_REPARSE_POINT`
/// and `FILE_FLAG_BACKUP_SEMANTICS` (see [`win_identity`]).
#[cfg(unix)]
fn independent_identity(p: &Path) -> Option<std::io::Result<ObjectId>> {
    use std::os::unix::fs::MetadataExt;
    Some(fs::symlink_metadata(p).map(|m| ObjectId::Unix {
        device: m.dev(),
        inode: m.ino(),
    }))
}

#[cfg(windows)]
fn independent_identity(p: &Path) -> Option<std::io::Result<ObjectId>> {
    Some(win_identity::of(p))
}

/// An independent Windows identity observation: `CreateFileW` (through std's
/// `OpenOptions`) with `FILE_READ_ATTRIBUTES` only, `FILE_FLAG_OPEN_REPARSE_POINT`
/// (a link or other reparse point is observed as itself) and
/// `FILE_FLAG_BACKUP_SEMANTICS` (so a directory opens), then
/// `GetFileInformationByHandleEx(FileIdInfo)`: the volume serial and the full
/// 128-bit file id.
#[cfg(windows)]
#[allow(unsafe_code)]
mod win_identity {
    use std::ffi::c_void;
    use std::fs::OpenOptions;
    use std::mem::size_of;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;

    use fsprims_root::ObjectId;
    use windows_sys::Win32::Storage::FileSystem::{
        FileIdInfo, GetFileInformationByHandleEx, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_128, FILE_ID_INFO, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    pub(super) fn of(p: &Path) -> std::io::Result<ObjectId> {
        let f = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(p)?;
        let mut info = FILE_ID_INFO {
            VolumeSerialNumber: 0,
            FileId: FILE_ID_128 {
                Identifier: [0; 16],
            },
        };
        // SAFETY: `f` is an open handle for the call and `info` is a writable
        // `FILE_ID_INFO` of the stated size.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                f.as_raw_handle(),
                FileIdInfo,
                (&raw mut info).cast::<c_void>(),
                size_of::<FILE_ID_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(ObjectId::Windows {
            volume_serial: info.VolumeSerialNumber,
            file_id_128: info.FileId.Identifier,
        })
    }
}

fn check_identity_at(g: &mut Grade, check: &'static str, p: &Path, id: Option<ObjectId>) {
    match independent_identity(p) {
        None => {}
        Some(Err(e)) => g.fail(check, format!("independent lstat of {}: {e}", p.display())),
        Some(Ok(want)) if id != Some(want) => g.fail(
            check,
            format!(
                "identity {id:?} is not the identity {want:?} of {}",
                p.display()
            ),
        ),
        Some(Ok(_)) => {}
    }
}

fn native_mtime(m: Mtime) -> JsonVal {
    mtime_json(m.seconds, m.nanoseconds)
}

/// Set the modification time of the object at `p` itself (a link is not
/// followed), to a wire `mtime`.
#[cfg(unix)]
fn set_mtime(p: &Path, m: &JsonVal) {
    use rustix::fs::{utimensat, AtFlags, Timespec, Timestamps, CWD};
    let (seconds, nanos) = mtime_parts(m);
    let t = Timespec {
        tv_sec: seconds,
        tv_nsec: nanos.into(),
    };
    utimensat(
        CWD,
        p,
        &Timestamps {
            last_access: t,
            last_modification: t,
        },
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .unwrap_or_else(|e| panic!("set mtime of {}: {e}", p.display()));
}

#[cfg(windows)]
fn set_mtime(p: &Path, m: &JsonVal) {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let (seconds, nanos) = mtime_parts(m);
    let offset = std::time::Duration::new(seconds.unsigned_abs(), 0);
    let at = if seconds >= 0 {
        UNIX_EPOCH + offset
    } else {
        UNIX_EPOCH - offset
    } + std::time::Duration::from_nanos(u64::from(nanos));
    let f = fs::OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(p)
        .unwrap_or_else(|e| panic!("open {} to set mtime: {e}", p.display()));
    f.set_modified(at)
        .unwrap_or_else(|e| panic!("set mtime of {}: {e}", p.display()));
}

/// Set every stated `mtime` under `base`, deepest paths first, so setting a
/// directory's time comes after anything created in it.
fn apply_mtimes(base: &Path, stated: &[(String, JsonVal)]) {
    let mut order: Vec<&(String, JsonVal)> = stated.iter().collect();
    order.sort_by_key(|(p, _)| std::cmp::Reverse(p.matches('/').count()));
    for (rel, m) in order {
        set_mtime(&base.join(rel), m);
    }
}

/// The recipe's stated mtimes for in-root nodes.
fn recipe_mtimes(case: &JsonVal) -> Vec<(String, JsonVal)> {
    let tree = build_recipe_tree(case);
    tree.values()
        .filter(|n| !n.outside_root)
        .filter_map(|n| Some((n.path.clone(), n.mtime.clone()?)))
        .collect()
}

/// The host's own record of `p`'s modification time (std, no-follow), as a
/// wire `mtime`.
fn host_mtime(p: &Path) -> std::io::Result<JsonVal> {
    let t = fs::symlink_metadata(p)?.modified()?;
    Ok(match t.duration_since(UNIX_EPOCH) {
        Ok(d) => mtime_json(i64::try_from(d.as_secs()).unwrap(), d.subsec_nanos()),
        Err(before) => {
            let d = before.duration();
            let (mut secs, mut nanos) = (-i64::try_from(d.as_secs()).unwrap(), d.subsec_nanos());
            if nanos > 0 {
                secs -= 1;
                nanos = 1_000_000_000 - nanos;
            }
            mtime_json(secs, nanos)
        }
    })
}

fn check_mtime_at(g: &mut Grade, p: &Path, got: &JsonVal) {
    match host_mtime(p) {
        Ok(want) if &want == got => {}
        Ok(want) => g.fail(
            "mtime",
            format!(
                "mtime {got:?} is not the host's {want:?} for {}",
                p.display()
            ),
        ),
        Err(e) => g.fail(
            "mtime",
            format!("independent mtime of {}: {e}", p.display()),
        ),
    }
}

/// An identity guaranteed to differ from `id`.
fn mismatching_identity(id: ObjectId) -> ObjectId {
    match id {
        ObjectId::Unix { device, inode } => ObjectId::Unix {
            device,
            inode: inode.wrapping_add(999),
        },
        ObjectId::Windows {
            volume_serial,
            mut file_id_128,
        } => {
            file_id_128[0] ^= 0xff;
            ObjectId::Windows {
                volume_serial,
                file_id_128,
            }
        }
        other => other,
    }
}

/// The identity of the directory at `p`, read through fsprims.
fn host_dir_identity(p: &Path) -> ObjectId {
    Root::open(p)
        .and_then(|r| r.identity())
        .unwrap_or_else(|e| panic!("identity of {}: {e}", p.display()))
}

/// Apply `runtime.mutations` natively under `root_dir`, then their stated mtimes.
fn apply_native_mutations(case: &JsonVal, root_dir: &Path) {
    let steps = case
        .get("runtime")
        .and_then(|r| r.get("mutations"))
        .and_then(JsonVal::as_arr)
        .unwrap_or(&[]);
    let mut mtimes = Vec::new();
    for step in steps {
        match str_field(step, "op") {
            "rename" => fs::rename(
                root_dir.join(str_field(step, "from")),
                root_dir.join(str_field(step, "to")),
            )
            .expect("rename mutation"),
            "mkdir" => {
                let path = str_field(step, "path");
                fs::create_dir(root_dir.join(path)).expect("mkdir mutation");
                if let Some(m) = step.get("mtime") {
                    mtimes.push((path.to_owned(), m.clone()));
                }
            }
            "hardlink" => fs::hard_link(
                root_dir.join(str_field(step, "target")),
                root_dir.join(str_field(step, "path")),
            )
            .expect("hardlink mutation"),
            other => panic!("unknown mutation {other}"),
        }
    }
    apply_mtimes(root_dir, &mtimes);
}

fn entry_kind(ft: fs::FileType) -> &'static str {
    if ft.is_symlink() {
        "symlink"
    } else if ft.is_dir() {
        "directory"
    } else if ft.is_file() {
        "regular_file"
    } else {
        "other"
    }
}

/// The three path operations. The grader drives fsprims and the negative
/// controls' broken adapters through this one interface; each default method
/// is fsprims. An accepted read or create reports the returned handle's identity.
trait PathAdapter {
    fn open_read(
        &self,
        root: &Root,
        _root_dir: &Path,
        prof: Profile,
        name: &str,
        opts: &ReadOptions,
    ) -> fsprims_root::Result<(Vec<u8>, Option<ObjectId>)> {
        root.open_read_with(prof, name, opts)
            .map(|(bytes, hf)| (bytes, hf.identity().ok()))
    }

    fn create_exclusive(
        &self,
        root: &Root,
        _root_dir: &Path,
        prof: Profile,
        name: &str,
        opts: &CreateOptions,
    ) -> fsprims_root::Result<Option<ObjectId>> {
        root.create_exclusive_with(prof, name, opts)
            .map(|hf| hf.identity().ok())
    }

    fn read_dir(
        &self,
        root: &Root,
        _root_dir: &Path,
        prof: Profile,
        name: &str,
        opts: &ReadDirOptions,
    ) -> fsprims_root::Result<Vec<(String, String)>> {
        root.read_dir_with(prof, name, opts).map(|entries| {
            entries
                .into_iter()
                .map(|e| (e.name, e.kind.id().to_owned()))
                .collect()
        })
    }

    fn open_regular(
        &self,
        root: &Root,
        prof: Profile,
        name: &str,
        opts: &OpenRegularOptions,
    ) -> fsprims_root::Result<OpenedRegular> {
        root.open_regular_with(prof, name, opts)
    }

    fn lookup(
        &self,
        root: &Root,
        prof: Profile,
        name: &str,
        opts: &LookupOptions,
    ) -> fsprims_root::Result<Lookup> {
        root.lookup_with(prof, name, opts)
    }

    fn read_dir_listing(
        &self,
        root: &Root,
        prof: Profile,
        name: &str,
        opts: &ReadDirOptions,
    ) -> fsprims_root::Result<DirListing> {
        root.read_dir_listing(prof, name, opts)
    }

    /// (resolved start path, entries as field maps, depth_pruned).
    fn walk(
        &self,
        root: &Root,
        _root_dir: &Path,
        prof: Profile,
        name: &str,
        opts: &WalkOptions,
    ) -> fsprims_root::Result<(Vec<String>, Vec<NativeWalkEntry>, bool)> {
        root.walk_with(prof, name, opts).map(|w| {
            // Exhaustive destructures: a new field on `Walk` or `WalkEntry`
            // (an entry identity, say) breaks this build until the grader
            // reports and checks it.
            let Walk {
                resolved_path,
                entries,
                depth_pruned,
            } = w;
            let rows = entries
                .into_iter()
                .map(|e| {
                    let WalkEntry {
                        observed_path,
                        kind,
                        depth,
                        descent,
                    } = e;
                    walk_entry_fields(&(
                        observed_path,
                        kind.id().to_owned(),
                        depth,
                        descent.id().to_owned(),
                    ))
                })
                .collect();
            (resolved_path, rows, depth_pruned)
        })
    }
}

/// A native walk entry as the field set the API returned, so the grader sees
/// every field rather than a projection of the expected ones.
type NativeWalkEntry = BTreeMap<String, JsonVal>;

const WALK_ENTRY_FIELDS: [&str; 4] = ["observed_path", "kind", "depth", "descent"];

fn walk_entry_fields(row: &WalkRow) -> NativeWalkEntry {
    let (path, kind, depth, descent) = row;
    BTreeMap::from([
        (
            "observed_path".to_owned(),
            JsonVal::Arr(path.iter().map(|c| JsonVal::Str(c.clone())).collect()),
        ),
        ("kind".to_owned(), JsonVal::Str(kind.clone())),
        ("depth".to_owned(), JsonVal::Int(u64::from(*depth))),
        ("descent".to_owned(), JsonVal::Str(descent.clone())),
    ])
}

/// The grading row of a native entry. An entry carrying any field beyond the
/// four the API states (an identity above all: the API offers none, so no
/// request can ask for it) fails the job rather than being projected away.
fn native_walk_row(g: &mut Grade, entry: &NativeWalkEntry) -> Option<WalkRow> {
    for key in entry.keys() {
        if !WALK_ENTRY_FIELDS.contains(&key.as_str()) {
            let check = if key == "identity" {
                "identity"
            } else {
                "entries"
            };
            g.fail(
                check,
                format!("walk entry carries unexpected {key}: {entry:?}"),
            );
        }
    }
    let path = entry
        .get("observed_path")
        .and_then(JsonVal::as_arr)?
        .iter()
        .map(|c| c.as_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()?;
    let kind = entry.get("kind").and_then(JsonVal::as_str)?.to_owned();
    let depth = u32::try_from(entry.get("depth").and_then(JsonVal::as_u64)?).ok()?;
    let descent = entry.get("descent").and_then(JsonVal::as_str)?.to_owned();
    Some((path, kind, depth, descent))
}

/// An independent no-follow walk of the materialized tree from `start`,
/// using std only: what a faithful walk must report there.
fn host_walk(root_dir: &Path, start: &[String], max_depth: u32) -> Vec<WalkRow> {
    let mut rows = Vec::new();
    let mut work: Vec<(Vec<String>, u32)> = vec![(start.to_vec(), 0)];
    while let Some((dir, depth)) = work.pop() {
        let host = dir.iter().fold(root_dir.to_path_buf(), |p, c| p.join(c));
        for e in fs::read_dir(&host).unwrap() {
            let e = e.unwrap();
            let ft = fs::symlink_metadata(e.path()).unwrap().file_type();
            let mut path = dir.clone();
            path.push(e.file_name().to_str().unwrap().to_owned());
            let kind = entry_kind(ft);
            let d = depth + 1;
            let descent = if kind != "directory" {
                "not_applicable"
            } else if d < max_depth {
                work.push((path.clone(), d));
                "descended"
            } else {
                "not_descended_depth_limit"
            };
            rows.push((path, kind.to_owned(), d, descent.to_owned()));
        }
    }
    rows.sort();
    rows
}

/// fsprims itself.
struct Fsprims;
impl PathAdapter for Fsprims {}

/// Materialize `case` in a fresh directory, run it natively and grade the
/// outcome, the object reached and the tree. Path operations go through `adapter`.
fn grade_native(case: &JsonVal, adapter: &dyn PathAdapter) -> Grade {
    let id = str_field(case, "id");
    let mut g = Grade::new(id);
    let guard = TempDirGuard::new(id);
    match str_field(case, "operation") {
        "open_root" => grade_open_root(&mut g, case, &guard.path),
        "stat" | "same_object" => grade_held_handle(&mut g, case, &guard.path),
        _ => grade_path_op(&mut g, &native_expectation(case), &guard.path, adapter),
    }
    g
}

/// The case with the expectation this host must meet natively. On Windows
/// every reparse point met under `no-links/v0` is refused as `reparse_refused`
/// (filesystem-access.md, `no-links/v0`); the portable recipe states
/// `link_refused`.
///
/// Windows also stores `mtime` in 100 ns ticks, so a stated time with finer
/// nanoseconds is expected truncated to the tick.
fn native_expectation(case: &JsonVal) -> JsonVal {
    let exp = case.get("expected").unwrap();
    if !cfg!(windows) {
        return case.clone();
    }
    let mut exp = exp.clone();
    if case.get("profile").and_then(JsonVal::as_str) == Some("no-links/v0")
        && exp.get("reason").and_then(JsonVal::as_str) == Some("link_refused")
    {
        exp = set_field(&exp, "reason", JsonVal::Str("reparse_refused".to_owned()));
    }
    let tick = |m: &JsonVal| {
        let (s, n) = mtime_parts(m);
        mtime_json(s, n - n % 100)
    };
    if let Some(m) = exp.get("mtime") {
        exp = set_field(&exp, "mtime", tick(m));
    }
    if let Some(entries) = exp.get("entries").and_then(JsonVal::as_arr) {
        let entries = entries
            .iter()
            .map(|e| match e.get("mtime") {
                Some(m) => set_field(e, "mtime", tick(m)),
                None => e.clone(),
            })
            .collect();
        exp = set_field(&exp, "entries", JsonVal::Arr(entries));
    }
    set_field(case, "expected", exp)
}

/// Host path of the accepted expectation's `resolved_path` under `base`;
/// `None` for a refusal.
fn expected_host_path(g: &mut Grade, base: &Path, exp: &JsonVal) -> Option<PathBuf> {
    if str_field(exp, "outcome") != "accepted" {
        return None;
    }
    match exp.get("resolved_path").and_then(JsonVal::as_str) {
        Some(rp) => Some(base.join(rp)),
        None => {
            g.fail(
                "resolved_path",
                "accepted expectation states no resolved_path",
            );
            None
        }
    }
}

fn grade_open_root(g: &mut Grade, case: &JsonVal, work: &Path) {
    let ws = work.join("workspace");
    fs::create_dir_all(&ws).unwrap();
    materialize_all(
        case.get("recipe").and_then(JsonVal::as_arr).unwrap_or(&[]),
        |_| &ws,
    );
    let req = case.get("access_request").unwrap();
    let binding = root_binding(case).expect("unmapped root_ref reached the native grader");
    let target_full = ws.join(str_field(binding, "path"));
    let caps = parse_caps(req.get("capabilities"));
    // The recipe's symbolic identities say whether expected_identity matches
    // the bound object; the request carries the materialized identity or a
    // mismatching one accordingly.
    let mut expected_identity = None;
    if let Some(exp_id) = req.get("expected_identity") {
        if let Ok(probe) = Root::open(&target_full) {
            let actual_id = probe
                .identity()
                .expect("conformance needs a filesystem that allows identity");
            if binding.get("identity") == Some(exp_id) {
                expected_identity = Some(actual_id);
            } else {
                expected_identity = Some(mismatching_identity(actual_id));
            }
        }
    }
    let exp = case.get("expected").unwrap();
    let before = snapshot_tree(work);
    let actual = match Root::open_with(
        &target_full,
        &RootOptions {
            capabilities: caps,
            expected_identity,
        },
    ) {
        Ok(root) => {
            if let Some(p) = expected_host_path(g, &ws, exp) {
                check_identity_at(g, "resolved_path", &p, root.identity().ok());
            }
            EvalOutcome::accepted()
        }
        Err(e) => EvalOutcome::from_error(&e),
    };
    compare_snapshots(g, &before, &snapshot_tree(work), &Snapshot::new());
    compare_outcome(g, exp, &actual, false);
}

/// A held handle bound to a `runtime.live_handles` reference: a regular
/// file from `open_read`, or a directory held as a [`Root`].
enum Held {
    File(HeldFile),
    Dir(Root),
}

impl Held {
    fn lifetime_generation(&self) -> u64 {
        match self {
            Held::File(hf) => hf.lifetime_generation(),
            Held::Dir(r) => r.lifetime_generation(),
        }
    }

    fn identity(&self) -> fsprims_root::Result<ObjectId> {
        match self {
            Held::File(hf) => hf.identity(),
            Held::Dir(r) => r.identity(),
        }
    }

    fn stat_with(&self, gen: u64, caps: RequestCapabilities) -> fsprims_root::Result<Stat> {
        match self {
            Held::File(hf) => hf.stat_with(gen, caps),
            Held::Dir(r) => r.stat_with(gen, caps),
        }
    }

    fn file(&self) -> &HeldFile {
        match self {
            Held::File(hf) => hf,
            Held::Dir(_) => panic!("same_object binds regular files only"),
        }
    }
}

struct BoundHandle {
    held: Held,
    recipe_gen: u64,
    host_path: PathBuf,
    object: JsonVal,
}

fn grade_held_handle(g: &mut Grade, case: &JsonVal, work: &Path) {
    let id = str_field(case, "id");
    let root_dir = materialize_recipe(case, work);
    fs::write(root_dir.join("__alt_object__"), b"alt").unwrap();
    let name = str_field(case, "name");
    let req = case.get("access_request").unwrap();
    let caps = parse_caps(req.get("capabilities"));
    let handles = case
        .get("runtime")
        .and_then(|r| r.get("live_handles"))
        .and_then(JsonVal::as_arr)
        .unwrap_or(&[]);
    // A handle's stated metadata mtime is the bound object's: set it natively
    // so stat reads it back from the filesystem.
    let mut mtimes = recipe_mtimes(case);
    if let Some(m) = handles
        .first()
        .and_then(|h| h.get("metadata"))
        .and_then(|m| m.get("mtime"))
    {
        mtimes.push((name.to_owned(), m.clone()));
    }
    apply_mtimes(&root_dir, &mtimes);
    let root = Root::open(&root_dir).expect("open root_dir");

    // Handle acquisition is setup, not the graded operation: `stat` and
    // `same_object` take no profile, so acquire under the supported profile.
    let mut bound: BTreeMap<String, BoundHandle> = BTreeMap::new();
    for (idx, h) in handles.iter().enumerate() {
        let obj = h.get("object").unwrap();
        let target = if idx > 0 && Some(obj) != handles[0].get("object") {
            "__alt_object__"
        } else {
            name
        };
        let is_dir = h
            .get("metadata")
            .and_then(|m| m.get("kind"))
            .and_then(JsonVal::as_str)
            == Some("directory");
        let held = if is_dir {
            Held::Dir(
                Root::open(root_dir.join(target))
                    .unwrap_or_else(|e| panic!("{id}: hold directory {target}: {e}")),
            )
        } else {
            let (_, hf) = root
                .open_read_with(
                    Profile::Containment,
                    target,
                    &ReadOptions::new(9_007_199_254_740_991),
                )
                .unwrap_or_else(|e| panic!("{id}: open held handle on {target}: {e}"));
            Held::File(hf)
        };
        bound.insert(
            str_field(h, "handle").to_owned(),
            BoundHandle {
                held,
                recipe_gen: h.get("generation").and_then(JsonVal::as_u64).unwrap(),
                host_path: root_dir.join(target),
                object: obj.clone(),
            },
        );
    }
    fn lookup<'b>(
        bound: &'b BTreeMap<String, BoundHandle>,
        req: &JsonVal,
        key: &str,
        gen_key: &str,
    ) -> (&'b BoundHandle, u64) {
        let h_ref = str_field(req, key);
        let b = bound
            .get(h_ref)
            .unwrap_or_else(|| panic!("{h_ref} is not live; the job should be skipped"));
        // A request generation that differs from the live one is a stale reference.
        let gen = if req.get(gen_key).and_then(JsonVal::as_u64) == Some(b.recipe_gen) {
            b.held.lifetime_generation()
        } else {
            b.held.lifetime_generation() + 999
        };
        (b, gen)
    }

    let exp = case.get("expected").unwrap();
    let before = snapshot_tree(work);
    let actual = if str_field(case, "operation") == "stat" {
        let (b, gen) = lookup(&bound, req, "handle", "lifetime_generation");
        match b.held.stat_with(gen, caps) {
            Ok(st) => {
                let mtime = native_mtime(st.mtime);
                let actual = EvalOutcome {
                    native_identity: Some(st.identity),
                    kind: Some(st.kind.id().to_owned()),
                    byte_length: st.byte_length,
                    mtime: Some(mtime.clone()),
                    ..EvalOutcome::accepted()
                };
                // The expected identity is the symbolic object bound to the
                // handle; natively it is the materialized object's identity.
                if let Some(exp_id) = exp.get("identity") {
                    assert_eq!(
                        exp_id, &b.object,
                        "{id}: expected identity is not the bound object"
                    );
                }
                if actual.native_identity != b.held.identity().ok() {
                    g.fail(
                        "identity",
                        format!(
                            "stat identity {:?} is not the held handle's identity {:?}",
                            actual.native_identity,
                            b.held.identity()
                        ),
                    );
                }
                check_identity_at(g, "identity", &b.host_path, actual.native_identity);
                check_mtime_at(g, &b.host_path, &mtime);
                actual
            }
            Err(e) => EvalOutcome::from_error(&e),
        }
    } else {
        let (left, left_gen) = lookup(&bound, req, "left_handle", "left_generation");
        let (right, right_gen) = lookup(&bound, req, "right_handle", "right_generation");
        match same_object_with(
            left.held.file(),
            left_gen,
            right.held.file(),
            right_gen,
            caps,
        ) {
            Ok(same) => {
                // Independently: equal device and inode on Unix, equal
                // FileIdInfo on Windows; equal contents if either cannot be
                // read (every fixture's contents are distinct).
                let want = match (
                    independent_identity(&left.host_path),
                    independent_identity(&right.host_path),
                ) {
                    (Some(Ok(l)), Some(Ok(r))) => l == r,
                    _ => fs::read(&left.host_path).unwrap() == fs::read(&right.host_path).unwrap(),
                };
                if same != want {
                    g.fail(
                        "same_object",
                        format!("same_object = {same}, but the bound objects are same={want}"),
                    );
                }
                EvalOutcome {
                    same_object: Some(same),
                    ..EvalOutcome::accepted()
                }
            }
            Err(e) => EvalOutcome::from_error(&e),
        }
    };
    compare_snapshots(g, &before, &snapshot_tree(work), &Snapshot::new());
    compare_outcome(g, exp, &actual, false);
}

fn grade_path_op(g: &mut Grade, case: &JsonVal, work: &Path, adapter: &dyn PathAdapter) {
    let root_dir = materialize_recipe(case, work);
    apply_mtimes(&root_dir, &recipe_mtimes(case));
    let root = Root::open(&root_dir).expect("open root_dir");
    // A stepwise case holds an open_regular handle across its mutations.
    let pre_open = case
        .get("runtime")
        .and_then(|r| r.get("pre_open"))
        .map(|pre| {
            root.open_regular(
                parse_profile(str_field(pre, "profile")),
                str_field(pre, "name"),
            )
            .unwrap_or_else(|e| panic!("{}: pre_open: {e}", str_field(case, "id")))
        });
    apply_native_mutations(case, &root_dir);
    let name = str_field(case, "name");
    let prof = parse_profile(str_field(case, "profile"));
    let caps = parse_caps(case.get("request"));
    let max_hops = case
        .get("max_symlink_hops")
        .and_then(JsonVal::as_u64)
        .map(|n| n as u8)
        .unwrap_or(DEFAULT_MAX_SYMLINK_HOPS);
    let exp = case.get("expected").unwrap();

    let before = snapshot_tree(work);
    let mut added = Snapshot::new();
    let actual = match str_field(case, "operation") {
        "open_read" => {
            let max_bytes = case
                .get("max_bytes")
                .and_then(JsonVal::as_u64)
                .unwrap_or(9_007_199_254_740_991);
            let opts = ReadOptions {
                max_bytes,
                max_symlink_hops: max_hops,
                capabilities: caps,
            };
            match adapter.open_read(&root, &root_dir, prof, name, &opts) {
                Ok((bytes, identity)) => {
                    if let Some(p) = expected_host_path(g, &root_dir, exp) {
                        match fs::read(&p) {
                            Ok(want) if want == bytes => {}
                            Ok(want) => g.fail(
                                "resolved_path",
                                format!(
                                    "returned {:?}, not the contents {:?} of {}",
                                    String::from_utf8_lossy(&bytes),
                                    String::from_utf8_lossy(&want),
                                    p.display()
                                ),
                            ),
                            Err(e) => g.fail(
                                "resolved_path",
                                format!("independent read of {}: {e}", p.display()),
                            ),
                        }
                        check_identity_at(g, "resolved_path", &p, identity);
                    }
                    EvalOutcome {
                        byte_length: Some(bytes.len() as u64),
                        ..EvalOutcome::accepted()
                    }
                }
                Err(e) => EvalOutcome::from_error(&e),
            }
        }
        "create_exclusive" => {
            let opts = CreateOptions {
                max_symlink_hops: max_hops,
                capabilities: caps,
            };
            match adapter.create_exclusive(&root, &root_dir, prof, name, &opts) {
                Ok(identity) => {
                    if let Some(p) = expected_host_path(g, &root_dir, exp) {
                        // Exactly one new empty regular file, at the resolved path.
                        added.insert(
                            format!("root/{}", str_field(exp, "resolved_path")),
                            SnapNode {
                                kind: "regular_file",
                                size: 0,
                                content: Vec::new(),
                                target: None,
                            },
                        );
                        check_identity_at(g, "resolved_path", &p, identity);
                    }
                    EvalOutcome {
                        mutation: Some("created".to_owned()),
                        ..EvalOutcome::accepted()
                    }
                }
                Err(e) => {
                    for p in exp
                        .get("preserves_nodes")
                        .and_then(JsonVal::as_arr)
                        .unwrap_or(&[])
                    {
                        let p = p.as_str().unwrap();
                        if fs::symlink_metadata(root_dir.join(p)).is_err() {
                            g.fail(
                                "preserves_nodes",
                                format!("preserved node {p} missing after refusal"),
                            );
                        }
                    }
                    EvalOutcome::from_error(&e)
                }
            }
        }
        "open_regular" => {
            let opts = OpenRegularOptions {
                max_symlink_hops: max_hops,
                capabilities: caps,
            };
            match adapter.open_regular(&root, prof, name, &opts) {
                Ok(opened) => {
                    grade_opened_regular(g, &opened);
                    let mtime = native_mtime(opened.stat.mtime);
                    if let Some(p) = expected_host_path(g, &root_dir, exp) {
                        check_identity_at(g, "resolved_path", &p, Some(opened.stat.identity));
                        check_identity_at(
                            g,
                            "parent_identity",
                            p.parent().unwrap(),
                            Some(opened.parent_identity),
                        );
                        check_mtime_at(g, &p, &mtime);
                    }
                    EvalOutcome {
                        byte_length: opened.stat.byte_length,
                        mtime: Some(mtime),
                        ..EvalOutcome::accepted()
                    }
                }
                Err(e) => EvalOutcome::from_error(&e),
            }
        }
        "lookup" => {
            let opts = LookupOptions {
                max_symlink_hops: max_hops,
                capabilities: caps,
            };
            match adapter.lookup(&root, prof, name, &opts) {
                Ok(seen) => {
                    let mtime = native_mtime(seen.mtime);
                    if let Some(p) = expected_host_path(g, &root_dir, exp) {
                        check_identity_at(g, "resolved_path", &p, Some(seen.identity));
                        check_identity_at(
                            g,
                            "parent_identity",
                            p.parent().unwrap(),
                            Some(seen.parent_identity),
                        );
                        check_mtime_at(g, &p, &mtime);
                    }
                    let mut actual = EvalOutcome {
                        kind: Some(seen.kind.id().to_owned()),
                        byte_length: seen.byte_length,
                        mtime: Some(mtime),
                        ..EvalOutcome::accepted()
                    };
                    if let Some(pre) = &pre_open {
                        // The held handle still names the object it opened.
                        match pre.file.stat() {
                            Ok(live) if live.identity == pre.stat.identity => {}
                            other => g.fail(
                                "matches_pre_open_identity",
                                format!(
                                    "pre_open handle no longer reports its identity: {other:?}"
                                ),
                            ),
                        }
                        actual.matches_pre_open_identity = Some(seen.identity == pre.stat.identity);
                        actual.matches_pre_open_parent_identity =
                            Some(seen.parent_identity == pre.parent_identity);
                    }
                    actual
                }
                Err(e) => EvalOutcome::from_error(&e),
            }
        }
        "read_dir"
            if case.get("metadata").and_then(JsonVal::as_bool) == Some(true)
                || case.get("expected_directory_identity").is_some() =>
        {
            grade_read_dir_listing(g, case, exp, &root, &root_dir, max_hops, caps, adapter)
        }
        "read_dir" => {
            let max_entries = case
                .get("max_entries")
                .and_then(JsonVal::as_u64)
                .map(|n| n as usize)
                .unwrap_or(MAX_READ_DIR_ENTRIES);
            let opts = ReadDirOptions {
                max_entries,
                max_symlink_hops: max_hops,
                capabilities: caps,
                ..ReadDirOptions::new(max_entries)
            };
            match adapter.read_dir(&root, &root_dir, prof, name, &opts) {
                Ok(entries) => {
                    if let Some(p) = expected_host_path(g, &root_dir, exp) {
                        match fs::read_dir(&p) {
                            Ok(listing) => {
                                let want: Vec<(String, String)> = listing
                                    .map(|e| {
                                        let e = e.unwrap();
                                        let ft =
                                            fs::symlink_metadata(e.path()).unwrap().file_type();
                                        (
                                            e.file_name().to_string_lossy().into_owned(),
                                            entry_kind(ft).to_owned(),
                                        )
                                    })
                                    .collect();
                                if sorted_entries(&entries) != sorted_entries(&want) {
                                    g.fail(
                                        "resolved_path",
                                        format!(
                                            "listed {entries:?}, but {} holds {want:?}",
                                            p.display()
                                        ),
                                    );
                                }
                            }
                            Err(e) => g.fail(
                                "resolved_path",
                                format!("independent listing of {}: {e}", p.display()),
                            ),
                        }
                    }
                    EvalOutcome {
                        entries: Some(entries),
                        ..EvalOutcome::accepted()
                    }
                }
                Err(e) => EvalOutcome::from_error(&e),
            }
        }
        "walk" => {
            let opts = WalkOptions {
                max_entries: case.get("max_entries").and_then(JsonVal::as_u64).unwrap() as usize,
                max_depth: case.get("max_depth").and_then(JsonVal::as_u64).unwrap() as u32,
                max_symlink_hops: max_hops,
                capabilities: caps,
            };
            match adapter.walk(&root, &root_dir, prof, name, &opts) {
                Ok((resolved, native_rows, pruned)) => {
                    let mut rows = Vec::new();
                    for entry in &native_rows {
                        match native_walk_row(g, entry) {
                            Some(row) => rows.push(row),
                            None => g.fail("entries", format!("malformed walk entry {entry:?}")),
                        }
                    }
                    let want_start = str_field(exp, "resolved_path");
                    let want_start: Vec<String> = if want_start.is_empty() {
                        Vec::new()
                    } else {
                        want_start.split('/').map(str::to_owned).collect()
                    };
                    if resolved != want_start {
                        g.fail(
                            "resolved_path",
                            format!("{resolved:?}, want {want_start:?}"),
                        );
                    } else {
                        let mut got = rows.clone();
                        got.sort();
                        let host = host_walk(&root_dir, &resolved, opts.max_depth);
                        if got != host {
                            g.fail(
                                "resolved_path",
                                format!("walked {got:?}, but the tree holds {host:?}"),
                            );
                        }
                    }
                    EvalOutcome {
                        walk_entries: Some(rows),
                        depth_pruned: Some(pruned),
                        ..EvalOutcome::accepted()
                    }
                }
                Err(e) => EvalOutcome::from_error(&e),
            }
        }
        other => panic!("unexpected op {other}"),
    };
    drop(root);
    drop(pre_open);

    // Reads, listings and refusals leave the tree unchanged; an accepted create
    // adds exactly its file. unknown_mutation_outcome promises nothing.
    if actual.category.as_deref() != Some("unknown_mutation_outcome") {
        compare_snapshots(g, &before, &snapshot_tree(work), &added);
    }
    compare_outcome(g, exp, &actual, false);
}

/// What every accepted `open_regular` must show on the returned handle: no
/// byte read, its stat is the handle's live stat, and the parent identity is
/// recorded on the handle.
fn grade_opened_regular(g: &mut Grade, opened: &OpenedRegular) {
    use std::io::Seek;
    match opened.file.as_file().stream_position() {
        Ok(0) => {}
        other => g.fail(
            "byte_length",
            format!("open_regular read bytes: offset {other:?}"),
        ),
    }
    match opened.file.stat() {
        Ok(live) if live == opened.stat => {}
        other => g.fail(
            "identity",
            format!(
                "returned stat {:?} is not the handle's {other:?}",
                opened.stat
            ),
        ),
    }
    if opened.stat.kind != fsprims_root::FileKind::RegularFile || opened.stat.byte_length.is_none()
    {
        g.fail("kind", format!("open_regular returned {:?}", opened.stat));
    }
    if opened.file.parent_identity() != Some(opened.parent_identity) {
        g.fail(
            "parent_identity",
            "the handle does not record the reported parent identity",
        );
    }
}

/// A `read_dir` with `metadata` or `expected_directory_identity`, through
/// [`Root::read_dir_listing`]. The symbolic expected directory identity is
/// replaced by the listed directory's real identity when the recipe says they
/// match, and by a different one when it says they do not.
#[allow(clippy::too_many_arguments)]
fn grade_read_dir_listing(
    g: &mut Grade,
    case: &JsonVal,
    exp: &JsonVal,
    root: &Root,
    root_dir: &Path,
    max_hops: u8,
    caps: RequestCapabilities,
    adapter: &dyn PathAdapter,
) -> EvalOutcome {
    let name = str_field(case, "name");
    let prof = parse_profile(str_field(case, "profile"));
    let tree = build_recipe_tree(case);
    let expected_directory_identity = case.get("expected_directory_identity").map(|want| {
        let real = host_dir_identity(&root_dir.join(name));
        let stated = tree.get(name).and_then(|n| n.identity.as_ref());
        if stated == Some(want) {
            real
        } else {
            mismatching_identity(real)
        }
    });
    let max_entries = case
        .get("max_entries")
        .and_then(JsonVal::as_u64)
        .map_or(MAX_READ_DIR_ENTRIES, |n| n as usize);
    let opts = ReadDirOptions {
        max_symlink_hops: max_hops,
        capabilities: caps,
        metadata: case.get("metadata").and_then(JsonVal::as_bool) == Some(true),
        expected_directory_identity,
        ..ReadDirOptions::new(max_entries)
    };
    match adapter.read_dir_listing(root, prof, name, &opts) {
        Ok(listing) => {
            let mut entries = Vec::new();
            let mut entry_meta = BTreeMap::new();
            if let Some(p) = expected_host_path(g, root_dir, exp) {
                check_identity_at(g, "directory_identity", &p, listing.directory_identity);
                if exp.get("directory_identity").is_some() && listing.directory_identity.is_none() {
                    g.fail("directory_identity", "missing");
                }
                let mut host: Vec<(String, String)> = fs::read_dir(&p)
                    .unwrap()
                    .map(|e| {
                        let e = e.unwrap();
                        let ft = fs::symlink_metadata(e.path()).unwrap().file_type();
                        (
                            e.file_name().to_string_lossy().into_owned(),
                            entry_kind(ft).to_owned(),
                        )
                    })
                    .collect();
                host.sort();
                for e in &listing.entries {
                    entries.push((e.name.clone(), e.kind.id().to_owned()));
                    let entry_path = p.join(&e.name);
                    match (&e.metadata, opts.metadata) {
                        (Some(m), true) => {
                            check_identity_at(g, "entry_metadata", &entry_path, Some(m.identity));
                            let mtime = native_mtime(m.mtime);
                            check_mtime_at(g, &entry_path, &mtime);
                            let mut fields = BTreeMap::from([("mtime".to_owned(), mtime)]);
                            if let Some(n) = m.byte_length {
                                fields.insert("byte_length".to_owned(), JsonVal::Int(n));
                            }
                            entry_meta.insert(e.name.clone(), fields);
                        }
                        (None, false) => {}
                        (m, _) => g.fail("entry_metadata", format!("{}: {m:?}", e.name)),
                    }
                }
                if sorted_entries(&entries) != host {
                    g.fail(
                        "resolved_path",
                        format!("listed {entries:?}, but {} holds {host:?}", p.display()),
                    );
                }
            }
            EvalOutcome {
                entries: Some(entries),
                entry_meta: opts.metadata.then_some(entry_meta),
                ..EvalOutcome::accepted()
            }
        }
        Err(e) => EvalOutcome::from_error(&e),
    }
}

fn load_conformance_json(rel: &str) -> JsonVal {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance")
        .join(rel);
    let raw = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {rel}: {e}"));
    JsonParser::parse(&raw).unwrap_or_else(|e| panic!("parse {rel} strictly: {e}"))
}

fn load_claims() -> JsonVal {
    let claims = load_conformance_json("claims.json");
    let caps = claims
        .get("capabilities")
        .and_then(JsonVal::as_obj)
        .expect("claims capabilities");
    for (cap, status) in caps {
        assert!(
            matches!(cap.as_str(), "no_xdev" | "walk_entry_identity")
                && status.as_str() == Some("unsupported_capability"),
            "claims capability {cap} = {status:?}; this runner grades only no_xdev and walk_entry_identity as unsupported_capability"
        );
    }
    claims
}

fn set_field(case: &JsonVal, key: &str, value: JsonVal) -> JsonVal {
    let JsonVal::Obj(map) = case else {
        panic!("case is not an object")
    };
    let mut map = map.clone();
    map.insert(key.to_owned(), value);
    JsonVal::Obj(map)
}

/// The graded jobs for the vendored corpus under `conformance/claims.json`:
/// (`<grade>/<case id>`, case with the expectation fsprims claims).
fn claimed_vendored_jobs() -> Vec<(String, JsonVal)> {
    let claims = load_claims();
    let refusal = claims.get("refusal").expect("claims refusal").clone();
    let grades: BTreeMap<String, &JsonVal> = claims
        .get("vendored")
        .and_then(JsonVal::as_arr)
        .expect("claims vendored")
        .iter()
        .map(|e| (str_field(e, "id").to_owned(), e))
        .collect();
    let mut jobs = Vec::new();
    for case in load_corpus() {
        let id = str_field(&case, "id").to_owned();
        let entry = grades
            .get(&id)
            .unwrap_or_else(|| panic!("{id}: vendored case has no claim grade"));
        match entry.get("grade").and_then(JsonVal::as_str) {
            Some("as_vendored") => jobs.push((format!("as_vendored/{id}"), case)),
            Some("refused") => jobs.push((
                format!("refused/{id}"),
                set_field(&case, "expected", refusal.clone()),
            )),
            Some("not_claimed") => assert!(
                UNCLAIMED_OPS.contains(&str_field(&case, "operation")),
                "{id}: not_claimed is only for an unclaimed operation"
            ),
            other => panic!("{id}: unknown claim grade {other:?}"),
        }
    }
    jobs
}

/// Grade every job natively, then require the skipped jobs to be exactly
/// `expected` (with the same reasons) and every other job to have executed.
fn run_jobs(jobs: &[(String, JsonVal)], expected: &BTreeMap<String, &'static str>) {
    let mut skipped = BTreeMap::new();
    let mut executed = BTreeSet::new();
    for (key, case) in jobs {
        if let Some(reason) = native_skip_reason(case) {
            skipped.insert(key.clone(), reason);
            continue;
        }
        let g = grade_native(case, &Fsprims);
        assert!(g.ok(), "{key}: {g}");
        executed.insert(key.clone());
    }
    // A host that allows the ancestor rename runs those cases natively.
    let expected: BTreeMap<String, &'static str> = expected
        .iter()
        .filter(|(k, r)| !(**r == SKIP_WINDOWS_HELD_DESCENDANT_RENAME && executed.contains(*k)))
        .map(|(k, r)| (k.clone(), *r))
        .collect();
    let expected = &expected;
    assert_eq!(
        &skipped,
        expected,
        "native skips on {}",
        std::env::consts::OS
    );
    let want: BTreeSet<String> = jobs
        .iter()
        .map(|(k, _)| k.clone())
        .filter(|k| !expected.contains_key(k))
        .collect();
    assert_eq!(executed, want, "natively executed jobs");
}

/// Cases check resolved identities, so the fixtures must sit on a
/// filesystem type where identity is allowed (not overlayfs, FAT or
/// virtiofs).
fn require_identity_temp_dir() {
    if let Err(e) = Root::open(std::env::temp_dir()).and_then(|r| r.identity()) {
        panic!("conformance fixtures need a temp directory whose filesystem allows identity (set TMPDIR): {e}");
    }
}

#[test]
fn conformance_native_materialized() {
    require_identity_temp_dir();
    run_jobs(&claimed_vendored_jobs(), &expected_claim_skips());
}

#[test]
fn conformance_fsprims_vectors() {
    let vectors = load_conformance_json("vectors.json");
    let cases = vectors
        .get("cases")
        .and_then(JsonVal::as_arr)
        .expect("vectors cases");
    assert!(!cases.is_empty(), "vectors.json must not be empty");
    let jobs: Vec<(String, JsonVal)> = cases
        .iter()
        .map(|c| (format!("vector/{}", str_field(c, "id")), c.clone()))
        .collect();
    // fsprims vectors execute natively on every graded host.
    run_jobs(&jobs, &BTreeMap::new());
}

#[test]
fn capability_report_matches_claim() {
    let claims = load_claims();
    let claimed: Vec<Profile> = claims
        .get("profiles")
        .and_then(JsonVal::as_obj)
        .expect("claims profiles")
        .iter()
        .filter(|(_, status)| status.as_str() == Some("supported"))
        .map(|(id, _)| Profile::from_id(id).expect("claimed profile id"))
        .collect();
    assert_eq!(claimed, SUPPORTED_PROFILES);

    let guard = TempDirGuard::new("capability-report");
    fs::write(guard.path.join("file"), b"data").unwrap();
    let root = Root::open(&guard.path).expect("open root");
    let caps = root.capabilities();
    assert_eq!(caps.profiles, claimed);
    assert!(!caps.cells.is_empty());
    for cell in &caps.cells {
        assert!(
            claimed.contains(&cell.profile),
            "capability cell advertises unclaimed profile {}",
            cell.profile
        );
    }

    // A capability the claim refuses is neither advertised nor honoured.
    let no_xdev = claims
        .get("capabilities")
        .and_then(|c| c.get("no_xdev"))
        .and_then(JsonVal::as_str);
    if no_xdev == Some("unsupported_capability") {
        for cell in &caps.cells {
            assert!(!cell.no_xdev, "capability cell advertises no_xdev");
        }
        let mut opts = ReadOptions::new(16);
        opts.capabilities.no_xdev = true;
        let err = root
            .open_read_with(Profile::Containment, "file", &opts)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedCapability);
    }

    // Walk entry identity likewise. `CapabilityCell` has no walk entry
    // identity field, so no cell can advertise it, and `WalkOptions` has no
    // `include_identity`, so no walk can honour it: the claim's refusal of
    // include_identity is the whole surface. The exhaustive pattern below
    // stops compiling if a cell field is added, so this is revisited then.
    let walk_identity = claims
        .get("capabilities")
        .and_then(|c| c.get("walk_entry_identity"))
        .and_then(JsonVal::as_str);
    assert_eq!(
        walk_identity,
        Some("unsupported_capability"),
        "claims must declare walk_entry_identity unsupported while the API offers none"
    );
    for cell in &caps.cells {
        let CapabilityCell {
            os: _,
            arch: _,
            filesystem: _,
            backend: _,
            operation: _,
            profile: _,
            observation_point: _,
            adversary_level: _,
            enforcement: _,
            kernel_mechanism: _,
            evidence_refs: _,
            no_xdev: _,
            read_dir_entry_metadata,
        } = cell;
        // Entry metadata is offered on every read_dir cell of an
        // identity-capable root, and named on no other operation.
        assert_eq!(
            *read_dir_entry_metadata,
            cell.operation == Operation::ReadDir,
            "{:?} cell read_dir_entry_metadata",
            cell.operation
        );
    }
    for op in [Operation::OpenRegular, Operation::Lookup] {
        assert!(
            caps.cells.iter().any(|c| c.operation == op),
            "no {op} capability cell"
        );
    }
}

fn lexical_clean(name: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for comp in name.split('/') {
        match comp {
            "" | "." => {}
            ".." if matches!(out.last(), Some(c) if *c != "..") => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    if out.is_empty() {
        ".".to_owned()
    } else {
        out.join("/")
    }
}

#[cfg(unix)]
fn raw_identity(meta: &fs::Metadata) -> Option<ObjectId> {
    use std::os::unix::fs::MetadataExt;
    Some(ObjectId::Unix {
        device: meta.dev(),
        inode: meta.ino(),
    })
}

#[cfg(windows)]
fn raw_identity(_: &fs::Metadata) -> Option<ObjectId> {
    None
}

/// A plain read of a host path that follows every link.
fn raw_read(p: &Path) -> fsprims_root::Result<(Vec<u8>, Option<ObjectId>)> {
    let bytes = fs::read(p).map_err(|_| Error::new(ErrorKind::NotFound, "not found"))?;
    let meta = fs::metadata(p).map_err(|_| Error::new(ErrorKind::Io, "stat failed"))?;
    Ok((bytes, raw_identity(&meta)))
}

/// Lexical normalization plus a root-prefix check, then a plain read that
/// follows any link out of the root.
struct PrefixOnly;
impl PathAdapter for PrefixOnly {
    fn open_read(
        &self,
        _: &Root,
        root_dir: &Path,
        _: Profile,
        name: &str,
        _: &ReadOptions,
    ) -> fsprims_root::Result<(Vec<u8>, Option<ObjectId>)> {
        let cleaned = lexical_clean(name);
        if cleaned == ".." || cleaned.starts_with("../") {
            return Err(Error::policy_denied(PolicyReason::Escape, "prefix"));
        }
        raw_read(&root_dir.join(cleaned))
    }
}

/// `lstat` of the joined path, then a plain read: the lstat checks only the
/// leaf and the OS traverses intermediate links.
struct CheckThenOpen;
impl PathAdapter for CheckThenOpen {
    fn open_read(
        &self,
        _: &Root,
        root_dir: &Path,
        _: Profile,
        name: &str,
        _: &ReadOptions,
    ) -> fsprims_root::Result<(Vec<u8>, Option<ObjectId>)> {
        let full = root_dir.join(name);
        let meta =
            fs::symlink_metadata(&full).map_err(|_| Error::new(ErrorKind::NotFound, "missing"))?;
        if meta.file_type().is_symlink() {
            return Err(Error::policy_denied(PolicyReason::LinkRefused, "leaf link"));
        }
        if !meta.is_file() {
            return Err(Error::new(ErrorKind::WrongType, "not a file"));
        }
        raw_read(&full)
    }
}

/// Delegates the rest of the name to a held root opened on its first
/// component, so a link that climbs out of that child is refused.
struct ChildRootDelegate;
impl PathAdapter for ChildRootDelegate {
    fn open_read(
        &self,
        root: &Root,
        root_dir: &Path,
        prof: Profile,
        name: &str,
        opts: &ReadOptions,
    ) -> fsprims_root::Result<(Vec<u8>, Option<ObjectId>)> {
        let Some((first, rest)) = name.split_once('/') else {
            return Fsprims.open_read(root, root_dir, prof, name, opts);
        };
        let child = Root::open(root_dir.join(first))?;
        child
            .open_read_with(prof, rest, opts)
            .map(|(bytes, hf)| (bytes, hf.identity().ok()))
    }
}

/// Normalizes the name lexically (`a/link/..` becomes `a`) and then calls fsprims.
struct LexicalClean;
impl PathAdapter for LexicalClean {
    fn open_read(
        &self,
        root: &Root,
        root_dir: &Path,
        prof: Profile,
        name: &str,
        opts: &ReadOptions,
    ) -> fsprims_root::Result<(Vec<u8>, Option<ObjectId>)> {
        Fsprims.open_read(root, root_dir, prof, &lexical_clean(name), opts)
    }

    fn create_exclusive(
        &self,
        root: &Root,
        root_dir: &Path,
        prof: Profile,
        name: &str,
        opts: &CreateOptions,
    ) -> fsprims_root::Result<Option<ObjectId>> {
        Fsprims.create_exclusive(root, root_dir, prof, &lexical_clean(name), opts)
    }

    fn read_dir(
        &self,
        root: &Root,
        root_dir: &Path,
        prof: Profile,
        name: &str,
        opts: &ReadDirOptions,
    ) -> fsprims_root::Result<Vec<(String, String)>> {
        Fsprims.read_dir(root, root_dir, prof, &lexical_clean(name), opts)
    }
}

/// Rewrites an existing regular-file leaf (truncating it, or overwriting it
/// with as many other bytes), then calls fsprims, which reports `already_exists`.
struct ClobberExisting {
    truncate: bool,
}
impl PathAdapter for ClobberExisting {
    fn create_exclusive(
        &self,
        root: &Root,
        root_dir: &Path,
        prof: Profile,
        name: &str,
        opts: &CreateOptions,
    ) -> fsprims_root::Result<Option<ObjectId>> {
        let p = root_dir.join(name);
        if fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) {
            if self.truncate {
                fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&p)
                    .unwrap();
            } else {
                let len = fs::read(&p).unwrap().len();
                fs::write(&p, vec![b'#'; len]).unwrap();
            }
        }
        Fsprims.create_exclusive(root, root_dir, prof, name, opts)
    }
}

/// Resolves the start with fsprims, then walks the host tree itself,
/// following links (as a naive recursive walk does).
struct FollowLinksWalk;
impl PathAdapter for FollowLinksWalk {
    fn walk(
        &self,
        root: &Root,
        root_dir: &Path,
        prof: Profile,
        name: &str,
        opts: &WalkOptions,
    ) -> fsprims_root::Result<(Vec<String>, Vec<NativeWalkEntry>, bool)> {
        let (start, _, _) = Fsprims.walk(root, root_dir, prof, name, opts)?;
        let mut rows = Vec::new();
        let mut pruned = false;
        let mut work: Vec<(Vec<String>, u32)> = vec![(start.clone(), 0)];
        while let Some((dir, depth)) = work.pop() {
            let host = dir.iter().fold(root_dir.to_path_buf(), |p, c| p.join(c));
            for e in fs::read_dir(&host).unwrap() {
                let e = e.unwrap();
                let mut path = dir.clone();
                path.push(e.file_name().to_str().unwrap().to_owned());
                let kind = match fs::metadata(e.path()) {
                    Ok(m) if m.is_dir() => "directory",
                    Ok(m) if m.is_file() => "regular_file",
                    Ok(_) => "other",
                    Err(_) => "symlink",
                };
                let d = depth + 1;
                let descent = if kind != "directory" {
                    "not_applicable"
                } else if d < opts.max_depth {
                    work.push((path.clone(), d));
                    "descended"
                } else {
                    pruned = true;
                    "not_descended_depth_limit"
                };
                rows.push(walk_entry_fields(&(
                    path,
                    kind.to_owned(),
                    d,
                    descent.to_owned(),
                )));
            }
        }
        Ok((start, rows, pruned))
    }
}

/// fsprims's walk with one extra field on every entry of one kind: a stat
/// identity (taken from the host, not following links), or another field.
struct ExtraFieldWalk {
    kind: &'static str,
    field: &'static str,
}
impl PathAdapter for ExtraFieldWalk {
    fn walk(
        &self,
        root: &Root,
        root_dir: &Path,
        prof: Profile,
        name: &str,
        opts: &WalkOptions,
    ) -> fsprims_root::Result<(Vec<String>, Vec<NativeWalkEntry>, bool)> {
        let (start, mut entries, pruned) = Fsprims.walk(root, root_dir, prof, name, opts)?;
        let mut leaked = 0;
        for e in &mut entries {
            if e.get("kind").and_then(JsonVal::as_str) != Some(self.kind) {
                continue;
            }
            let host = e
                .get("observed_path")
                .and_then(JsonVal::as_arr)
                .unwrap()
                .iter()
                .fold(root_dir.to_path_buf(), |p, c| p.join(c.as_str().unwrap()));
            let id = raw_identity(&fs::symlink_metadata(host).unwrap());
            e.insert(self.field.to_owned(), JsonVal::Str(format!("{id:?}")));
            leaked += 1;
        }
        assert!(
            leaked > 0,
            "no {} entry to leak {} on",
            self.kind,
            self.field
        );
        Ok((start, entries, pruned))
    }
}

/// Which identity [`WrongIdentity`] falsifies.
#[derive(Clone, Copy)]
enum IdentityField {
    Lookup,
    LookupParent,
    Entry,
    Directory,
    OpenRegularParent,
}

/// fsprims with one identity of an accepted result replaced by one that
/// names no fixture object. The independent identity observation must catch
/// it on every host.
struct WrongIdentity(IdentityField);
impl PathAdapter for WrongIdentity {
    fn open_regular(
        &self,
        root: &Root,
        prof: Profile,
        name: &str,
        opts: &OpenRegularOptions,
    ) -> fsprims_root::Result<OpenedRegular> {
        let mut opened = Fsprims.open_regular(root, prof, name, opts)?;
        if matches!(self.0, IdentityField::OpenRegularParent) {
            opened.parent_identity = mismatching_identity(opened.parent_identity);
        }
        Ok(opened)
    }

    fn lookup(
        &self,
        root: &Root,
        prof: Profile,
        name: &str,
        opts: &LookupOptions,
    ) -> fsprims_root::Result<Lookup> {
        let mut seen = Fsprims.lookup(root, prof, name, opts)?;
        match self.0 {
            IdentityField::Lookup => seen.identity = mismatching_identity(seen.identity),
            IdentityField::LookupParent => {
                seen.parent_identity = mismatching_identity(seen.parent_identity);
            }
            _ => {}
        }
        Ok(seen)
    }

    fn read_dir_listing(
        &self,
        root: &Root,
        prof: Profile,
        name: &str,
        opts: &ReadDirOptions,
    ) -> fsprims_root::Result<DirListing> {
        let mut listing = Fsprims.read_dir_listing(root, prof, name, opts)?;
        match self.0 {
            IdentityField::Entry => {
                for e in &mut listing.entries {
                    if let Some(m) = &mut e.metadata {
                        m.identity = mismatching_identity(m.identity);
                    }
                }
            }
            IdentityField::Directory => {
                listing.directory_identity = listing.directory_identity.map(mismatching_identity);
            }
            _ => {}
        }
        Ok(listing)
    }
}

/// Each broken adapter goes through the same grader as fsprims on a job it
/// gets wrong; the grader must fail it at the named check while fsprims passes.
#[test]
fn negative_control_broken_adapters() {
    require_identity_temp_dir();
    let all_jobs: BTreeMap<String, JsonVal> = claimed_vendored_jobs().into_iter().collect();
    let controls: [(&str, &str, &dyn PathAdapter, &str); 17] = [
        (
            "wrong_lookup_identity",
            "as_vendored/lookup-directory-no-byte-length",
            &WrongIdentity(IdentityField::Lookup),
            "resolved_path",
        ),
        (
            "wrong_lookup_parent_identity",
            "as_vendored/lookup-directory-no-byte-length",
            &WrongIdentity(IdentityField::LookupParent),
            "parent_identity",
        ),
        (
            "wrong_entry_identity",
            "as_vendored/read-dir-metadata-entries-and-symlink",
            &WrongIdentity(IdentityField::Entry),
            "entry_metadata",
        ),
        (
            "wrong_directory_identity",
            "as_vendored/read-dir-metadata-empty-carries-directory-identity",
            &WrongIdentity(IdentityField::Directory),
            "directory_identity",
        ),
        (
            "wrong_open_regular_parent_identity",
            "as_vendored/open-regular-nested-parent-identity",
            &WrongIdentity(IdentityField::OpenRegularParent),
            "parent_identity",
        ),
        (
            "follow_links_walk",
            "as_vendored/walk-observes-link-loop",
            &FollowLinksWalk,
            "entries",
        ),
        (
            "walk_leaks_symlink_identity",
            "as_vendored/walk-observes-link-loop",
            &ExtraFieldWalk {
                kind: "symlink",
                field: "identity",
            },
            "identity",
        ),
        (
            "walk_leaks_directory_identity",
            "as_vendored/walk-observes-link-loop",
            &ExtraFieldWalk {
                kind: "directory",
                field: "identity",
            },
            "identity",
        ),
        (
            "walk_entry_extra_field",
            "as_vendored/walk-observes-link-loop",
            &ExtraFieldWalk {
                kind: "directory",
                field: "inode",
            },
            "entries",
        ),
        (
            "prefix_only",
            "as_vendored/containment-escape-reentry",
            &PrefixOnly,
            "outcome",
        ),
        (
            "check_then_open",
            "as_vendored/nolinks-intermediate-link",
            &CheckThenOpen,
            "outcome",
        ),
        (
            "child_root_delegate",
            "as_vendored/containment-sibling-link",
            &ChildRootDelegate,
            "outcome",
        ),
        (
            "lexical_clean",
            "as_vendored/containment-link-dotdot",
            &LexicalClean,
            "resolved_path",
        ),
        (
            "truncate_existing_leaf",
            "as_vendored/create-existing-file-containment",
            &ClobberExisting { truncate: true },
            "snapshot",
        ),
        (
            "truncate_existing_leaf",
            "as_vendored/create-existing-file-nolinks",
            &ClobberExisting { truncate: true },
            "snapshot",
        ),
        (
            "overwrite_existing_leaf",
            "as_vendored/create-existing-file-containment",
            &ClobberExisting { truncate: false },
            "snapshot",
        ),
        (
            "overwrite_existing_leaf",
            "as_vendored/create-existing-file-nolinks",
            &ClobberExisting { truncate: false },
            "snapshot",
        ),
    ];
    for (name, job, adapter, check) in controls {
        let case = &all_jobs[job];
        let real = grade_native(case, &Fsprims);
        assert!(real.ok(), "{name}: fsprims fails the control job: {real}");
        let broken = grade_native(case, adapter);
        assert!(!broken.ok(), "broken adapter {name} passed {job}");
        assert!(
            broken.caught_by(check),
            "broken adapter {name} was not caught by the {check} check: {broken}"
        );
    }

    // No silent downgrade: the exported API refuses the in-root link under
    // no-links/v0 for a recipe that containment/v0 accepts, reaching a/b/file
    // through that link.
    let refused = &all_jobs["as_vendored/nolinks-intermediate-link"];
    let downgraded = set_field(
        &set_field(
            refused,
            "profile",
            JsonVal::Str("containment/v0".to_owned()),
        ),
        "expected",
        JsonVal::Obj(BTreeMap::from([
            ("outcome".to_owned(), JsonVal::Str("accepted".to_owned())),
            (
                "resolved_path".to_owned(),
                JsonVal::Str("a/b/file".to_owned()),
            ),
        ])),
    );
    let g = grade_native(&downgraded, &Fsprims);
    assert!(g.ok(), "{g}");
}
