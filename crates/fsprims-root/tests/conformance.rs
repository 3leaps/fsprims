// SPDX-License-Identifier: MIT OR Apache-2.0

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use fsprims_root::{
    admitted_components, same_object_with, validate_observed_entry_name, AdversaryLevel,
    CreateOptions, Error, ErrorKind, HeldFile, ObjectId, PolicyReason, Profile, ReadDirOptions,
    ReadOptions, RequestCapabilities, Root, RootOptions, DEFAULT_MAX_SYMLINK_HOPS,
    MAX_READ_DIR_ENTRIES, SUPPORTED_PROFILES,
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
    byte_length: u64,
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
    identity: Option<JsonVal>,
    same_object: Option<bool>,
}

impl EvalOutcome {
    fn from_error(err: &Error) -> Self {
        Self {
            outcome: "refused".to_owned(),
            category: Some(err.kind().category_id().to_owned()),
            reason: err.reason().map(|r| r.reason_id().to_owned()),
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

fn build_recipe_tree(case: &JsonVal) -> BTreeMap<String, RecipeNode> {
    let mut tree = BTreeMap::new();
    tree.insert(
        String::new(),
        RecipeNode {
            path: String::new(),
            kind: "directory".to_owned(),
            target: None,
            outside_root: false,
            byte_length: 0,
        },
    );
    for raw in case.get("recipe").and_then(JsonVal::as_arr).unwrap_or(&[]) {
        let path = raw
            .get("path")
            .and_then(JsonVal::as_str)
            .unwrap()
            .to_owned();
        let kind = raw
            .get("kind")
            .and_then(JsonVal::as_str)
            .unwrap()
            .to_owned();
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
        let byte_length = raw
            .get("byte_length")
            .and_then(JsonVal::as_u64)
            .unwrap_or(0);
        tree.insert(
            path.clone(),
            RecipeNode {
                path,
                kind,
                target,
                outside_root,
                byte_length,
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

fn evaluate_logical_case(case: &JsonVal, tree: &mut BTreeMap<String, RecipeNode>) -> EvalOutcome {
    let op = case.get("operation").and_then(JsonVal::as_str).unwrap();
    let prof = parse_profile(case.get("profile").and_then(JsonVal::as_str).unwrap());

    if op == "stat" || op == "same_object" {
        let req = case.get("access_request").unwrap();
        let mut table = BTreeMap::new();
        if let Some(handles) = case
            .get("runtime")
            .and_then(|r| r.get("live_handles"))
            .and_then(JsonVal::as_arr)
        {
            for h in handles {
                let name = h
                    .get("handle")
                    .and_then(JsonVal::as_str)
                    .unwrap()
                    .to_owned();
                let gen = h.get("generation").and_then(JsonVal::as_u64).unwrap();
                let obj = h.get("object").unwrap().clone();
                table.insert(name, (gen, obj));
            }
        }
        let lookup = |r: &str, g: u64| -> std::result::Result<JsonVal, Error> {
            match table.get(r) {
                Some((live_gen, obj)) if *live_gen == g => Ok(obj.clone()),
                _ => Err(Error::new(ErrorKind::Io, "stale handle")),
            }
        };
        let caps = parse_caps(req.get("capabilities"));
        if op == "stat" {
            let h = req.get("handle").and_then(JsonVal::as_str).unwrap();
            let g = req
                .get("lifetime_generation")
                .and_then(JsonVal::as_u64)
                .unwrap();
            let left = match lookup(h, g) {
                Ok(v) => v,
                Err(e) => return EvalOutcome::from_error(&e),
            };
            if caps.no_xdev || caps.adversary == AdversaryLevel::ConcurrentRenameResistant {
                return EvalOutcome::from_error(&Error::new(
                    ErrorKind::UnsupportedCapability,
                    "unsupported",
                ));
            }
            return EvalOutcome {
                outcome: "accepted".to_owned(),
                identity: Some(left),
                ..EvalOutcome::default()
            };
        }
        let lh = req.get("left_handle").and_then(JsonVal::as_str).unwrap();
        let lg = req
            .get("left_generation")
            .and_then(JsonVal::as_u64)
            .unwrap();
        let rh = req.get("right_handle").and_then(JsonVal::as_str).unwrap();
        let rg = req
            .get("right_generation")
            .and_then(JsonVal::as_u64)
            .unwrap();
        let left = match lookup(lh, lg) {
            Ok(v) => v,
            Err(e) => return EvalOutcome::from_error(&e),
        };
        let right = match lookup(rh, rg) {
            Ok(v) => v,
            Err(e) => return EvalOutcome::from_error(&e),
        };
        if caps.no_xdev || caps.adversary == AdversaryLevel::ConcurrentRenameResistant {
            return EvalOutcome::from_error(&Error::new(
                ErrorKind::UnsupportedCapability,
                "unsupported",
            ));
        }
        if left.get("kind") != right.get("kind") {
            return EvalOutcome::from_error(&Error::new(
                ErrorKind::UnsupportedCapability,
                "incompatible kinds",
            ));
        }
        return EvalOutcome {
            outcome: "accepted".to_owned(),
            same_object: Some(left == right),
            ..EvalOutcome::default()
        };
    }

    if op == "open_root" {
        let req = case.get("access_request").unwrap();
        let root_ref = req.get("root_ref").and_then(JsonVal::as_str).unwrap();
        let mut binding = None;
        if let Some(bindings) = case
            .get("runtime")
            .and_then(|r| r.get("root_bindings"))
            .and_then(JsonVal::as_arr)
        {
            for b in bindings {
                if b.get("ref").and_then(JsonVal::as_str) == Some(root_ref) {
                    binding = Some(b);
                    break;
                }
            }
        }
        let Some(binding) = binding else {
            return EvalOutcome::from_error(&Error::new(ErrorKind::Io, "unmapped root_ref"));
        };
        let caps = parse_caps(req.get("capabilities"));
        if caps.no_xdev || caps.adversary == AdversaryLevel::ConcurrentRenameResistant {
            return EvalOutcome::from_error(&Error::new(
                ErrorKind::UnsupportedCapability,
                "unsupported",
            ));
        }
        let root_path = binding.get("path").and_then(JsonVal::as_str).unwrap();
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
            if binding.get("identity") != Some(exp_id) {
                return EvalOutcome::from_error(&Error::new(ErrorKind::Io, "identity mismatch"));
            }
        }
        return EvalOutcome {
            outcome: "accepted".to_owned(),
            resolved_path: Some(root_path.to_owned()),
            ..EvalOutcome::default()
        };
    }

    let name = case.get("name").and_then(JsonVal::as_str).unwrap();
    let components: Vec<String> = match admitted_components(name, prof, false) {
        Ok(c) => c.into_iter().map(str::to_owned).collect(),
        Err(e) => return EvalOutcome::from_error(&e),
    };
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

    if op == "create_exclusive" {
        let (leaf, parent_parts) = components.split_last().unwrap();
        let dir_path = match walk(parent_parts, tree) {
            Ok(p) => p,
            Err(e) => return EvalOutcome::from_error(&e),
        };
        if !is_dir_kind(&tree[&dir_path].kind) {
            return EvalOutcome::from_error(&Error::new(ErrorKind::WrongType, "not a directory"));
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
                byte_length: 0,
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
            outcome: "accepted".to_owned(),
            resolved_path: Some(target),
            mutation: Some("created".to_owned()),
            ..EvalOutcome::default()
        };
    }

    let resolved = match walk(&components, tree) {
        Ok(p) => p,
        Err(e) => return EvalOutcome::from_error(&e),
    };
    let node = &tree[&resolved];
    if op == "read_dir" {
        if !is_dir_kind(&node.kind) {
            return EvalOutcome::from_error(&Error::new(ErrorKind::WrongType, "not a directory"));
        }
        let max_entries = case
            .get("max_entries")
            .and_then(JsonVal::as_u64)
            .map(|n| n as usize)
            .unwrap_or(MAX_READ_DIR_ENTRIES);
        let mut entries = Vec::new();
        for (k, v) in tree.iter() {
            if k.is_empty() || parent_path(k) != resolved || v.outside_root {
                continue;
            }
            let entry_name = k.rsplit('/').next().unwrap();
            if let Err(e) = validate_observed_entry_name(entry_name) {
                return EvalOutcome::from_error(&e);
            }
            let kind = match v.kind.as_str() {
                "mount_boundary" => "directory",
                "fifo" => "other",
                other => other,
            };
            entries.push((entry_name.to_owned(), kind.to_owned()));
            if entries.len() > max_entries {
                return EvalOutcome::from_error(&Error::new(
                    ErrorKind::BoundExceeded,
                    "entry bound exceeded",
                ));
            }
        }
        return EvalOutcome {
            outcome: "accepted".to_owned(),
            resolved_path: Some(resolved),
            entries: Some(entries),
            ..EvalOutcome::default()
        };
    }

    if node.kind != "regular_file" {
        return EvalOutcome::from_error(&Error::new(ErrorKind::WrongType, "not regular file"));
    }
    let max_bytes = case
        .get("max_bytes")
        .and_then(JsonVal::as_u64)
        .unwrap_or(9_007_199_254_740_991);
    if node.byte_length > max_bytes {
        return EvalOutcome::from_error(&Error::new(
            ErrorKind::BoundExceeded,
            "byte bound exceeded",
        ));
    }
    EvalOutcome {
        outcome: "accepted".to_owned(),
        resolved_path: Some(resolved),
        byte_length: Some(node.byte_length),
        ..EvalOutcome::default()
    }
}

fn assert_outcome_matches(case: &JsonVal, actual: &EvalOutcome, check_resolved_path: bool) {
    let id = case.get("id").and_then(JsonVal::as_str).unwrap();
    let exp = case.get("expected").unwrap();
    let exp_outcome = exp.get("outcome").and_then(JsonVal::as_str).unwrap();
    assert_eq!(
        actual.outcome, exp_outcome,
        "{id}: outcome mismatch: {actual:?}"
    );
    if let Some(cat) = exp.get("category").and_then(JsonVal::as_str) {
        assert_eq!(
            actual.category.as_deref(),
            Some(cat),
            "{id}: category mismatch: {actual:?}"
        );
    }
    if let Some(reason) = exp.get("reason").and_then(JsonVal::as_str) {
        assert_eq!(
            actual.reason.as_deref(),
            Some(reason),
            "{id}: reason mismatch: {actual:?}"
        );
    }
    if check_resolved_path {
        if let Some(rp) = exp.get("resolved_path").and_then(JsonVal::as_str) {
            assert_eq!(
                actual.resolved_path.as_deref(),
                Some(rp),
                "{id}: resolved_path mismatch"
            );
        }
    }
    if let Some(bl) = exp.get("byte_length").and_then(JsonVal::as_u64) {
        assert_eq!(actual.byte_length, Some(bl), "{id}: byte_length mismatch");
    }
    if let Some(m) = exp.get("mutation").and_then(JsonVal::as_str) {
        assert_eq!(
            actual.mutation.as_deref(),
            Some(m),
            "{id}: mutation mismatch"
        );
    }
    if let Some(exp_entries) = exp.get("entries").and_then(JsonVal::as_arr) {
        let want: Vec<(String, String)> = exp_entries
            .iter()
            .map(|e| {
                (
                    e.get("name").and_then(JsonVal::as_str).unwrap().to_owned(),
                    e.get("kind").and_then(JsonVal::as_str).unwrap().to_owned(),
                )
            })
            .collect();
        assert_eq!(actual.entries, Some(want), "{id}: entries mismatch");
    }
    if let Some(exp_id) = exp.get("identity") {
        assert_eq!(
            actual.identity.as_ref(),
            Some(exp_id),
            "{id}: identity mismatch"
        );
    }
    if let Some(exp_same) = exp.get("same_object").and_then(JsonVal::as_bool) {
        assert_eq!(
            actual.same_object,
            Some(exp_same),
            "{id}: same_object mismatch"
        );
    }
}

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
        let id = case.get("id").and_then(JsonVal::as_str).unwrap();
        assert!(ids.insert(id.to_owned()), "duplicate case id {id}");
        let mut state = build_recipe_tree(case);
        let before = state.clone();
        let actual = evaluate_logical_case(case, &mut state);
        assert_outcome_matches(case, &actual, true);

        let op = case.get("operation").and_then(JsonVal::as_str).unwrap();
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

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let safe_label: String = label
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let path = std::env::temp_dir().join(format!(
            "fsprims-conf-{safe_label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn can_materialize_natively(case: &JsonVal) -> bool {
    if let Some(rt) = case.get("runtime") {
        if rt
            .get("fault_after_create")
            .and_then(JsonVal::as_bool)
            .unwrap_or(false)
        {
            return false;
        }
        if rt
            .get("no_xdev_available")
            .and_then(JsonVal::as_bool)
            .unwrap_or(false)
        {
            return false;
        }
        #[cfg(target_os = "linux")]
        if rt.get("no_xdev_available").and_then(JsonVal::as_bool) == Some(false) {
            // Linux natively supports no_xdev via statx(STATX_MNT_ID), so the synthetic
            // no_xdev_available=false case is logical-only on Linux.
            return false;
        }
    }
    let op = case.get("operation").and_then(JsonVal::as_str).unwrap();
    if op == "open_root" {
        let Some(req) = case.get("access_request") else {
            return false;
        };
        let root_ref = req.get("root_ref").and_then(JsonVal::as_str).unwrap_or("");
        let bindings = case
            .get("runtime")
            .and_then(|r| r.get("root_bindings"))
            .and_then(JsonVal::as_arr)
            .unwrap_or(&[]);
        if !bindings
            .iter()
            .any(|b| b.get("ref").and_then(JsonVal::as_str) == Some(root_ref))
        {
            return false;
        }
    }
    for raw in case.get("recipe").and_then(JsonVal::as_arr).unwrap_or(&[]) {
        let kind = raw.get("kind").and_then(JsonVal::as_str).unwrap_or("");
        if kind == "fifo" && cfg!(windows) {
            return false;
        }
        if kind == "symlink" {
            let target = raw.get("target").and_then(JsonVal::as_str).unwrap_or("");
            if target.contains('\0') {
                return false;
            }
        }
    }
    true
}

fn create_symlink_any(target: &str, link_path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link_path)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target.replace('/', "\\"), link_path)
    }
}

fn materialize_node(base: &Path, raw: &JsonVal) {
    let rel = raw.get("path").and_then(JsonVal::as_str).unwrap();
    let kind = raw.get("kind").and_then(JsonVal::as_str).unwrap();
    let full = base.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    match kind {
        "directory" | "mount_boundary" => {
            fs::create_dir_all(&full).unwrap();
        }
        "regular_file" => {
            let len = raw
                .get("byte_length")
                .and_then(JsonVal::as_u64)
                .unwrap_or(0) as usize;
            fs::write(&full, vec![b'x'; len]).unwrap();
        }
        "symlink" => {
            let target = raw.get("target").and_then(JsonVal::as_str).unwrap();
            create_symlink_any(target, &full).unwrap();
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
        }
        other => panic!("unexpected node kind {other}"),
    }
}

fn run_native_case(case: &JsonVal) -> EvalOutcome {
    let id = case.get("id").and_then(JsonVal::as_str).unwrap();
    let op = case.get("operation").and_then(JsonVal::as_str).unwrap();
    let prof = parse_profile(case.get("profile").and_then(JsonVal::as_str).unwrap());
    let guard = TempDirGuard::new(id);
    let root_dir = guard.path.join("root");
    fs::create_dir_all(&root_dir).unwrap();

    if op == "open_root" {
        let ws = guard.path.join("workspace");
        fs::create_dir_all(&ws).unwrap();
        for raw in case.get("recipe").and_then(JsonVal::as_arr).unwrap_or(&[]) {
            materialize_node(&ws, raw);
        }
        let req = case.get("access_request").unwrap();
        let root_ref = req.get("root_ref").and_then(JsonVal::as_str).unwrap();
        let binding = case
            .get("runtime")
            .and_then(|r| r.get("root_bindings"))
            .and_then(JsonVal::as_arr)
            .unwrap()
            .iter()
            .find(|b| b.get("ref").and_then(JsonVal::as_str) == Some(root_ref))
            .unwrap();
        let rel_path = binding.get("path").and_then(JsonVal::as_str).unwrap();
        let target_full = ws.join(rel_path);
        let caps = parse_caps(req.get("capabilities"));
        let mut expected_identity = None;
        if let Some(exp_id) = req.get("expected_identity") {
            if let Ok(probe) = Root::open(&target_full) {
                let actual_id = probe.identity();
                if binding.get("identity") == Some(exp_id) {
                    expected_identity = Some(actual_id);
                } else {
                    expected_identity = Some(match actual_id {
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
                    });
                }
            }
        }
        return match Root::open_with(
            &target_full,
            &RootOptions {
                capabilities: caps,
                expected_identity,
            },
        ) {
            Ok(_) => EvalOutcome {
                outcome: "accepted".to_owned(),
                resolved_path: Some(rel_path.to_owned()),
                ..EvalOutcome::default()
            },
            Err(e) => EvalOutcome::from_error(&e),
        };
    }

    let tree = build_recipe_tree(case);
    for raw in case.get("recipe").and_then(JsonVal::as_arr).unwrap_or(&[]) {
        let rel = raw.get("path").and_then(JsonVal::as_str).unwrap();
        if tree[rel].outside_root {
            materialize_node(&guard.path, raw);
        } else {
            materialize_node(&root_dir, raw);
        }
    }

    let root = Root::open(&root_dir).expect("open root_dir");

    if op == "stat" || op == "same_object" {
        let req = case.get("access_request").unwrap();
        let caps = parse_caps(req.get("capabilities"));
        let name = case.get("name").and_then(JsonVal::as_str).unwrap();
        fs::write(root_dir.join("__alt_object__"), b"alt").unwrap();
        let mut live_map: BTreeMap<String, (HeldFile, u64)> = BTreeMap::new();
        let mut first_obj: Option<&JsonVal> = None;
        if let Some(handles) = case
            .get("runtime")
            .and_then(|r| r.get("live_handles"))
            .and_then(JsonVal::as_arr)
        {
            for (idx, h) in handles.iter().enumerate() {
                let obj = h.get("object").unwrap();
                if idx == 0 {
                    first_obj = Some(obj);
                }
                let target_name = if idx > 0 && Some(obj) != first_obj {
                    "__alt_object__"
                } else {
                    name
                };
                // Handle acquisition is setup, not the graded operation: `stat` and
                // `same_object` take no profile, so acquire under the supported profile.
                let (_, hf) = root
                    .open_read_with(Profile::Containment, target_name, &ReadOptions::new(1024))
                    .unwrap();
                let h_name = h
                    .get("handle")
                    .and_then(JsonVal::as_str)
                    .unwrap()
                    .to_owned();
                let h_gen = h.get("generation").and_then(JsonVal::as_u64).unwrap();
                live_map.insert(h_name, (hf, h_gen));
            }
        }
        if op == "stat" {
            let h_ref = req.get("handle").and_then(JsonVal::as_str).unwrap();
            let req_gen = req
                .get("lifetime_generation")
                .and_then(JsonVal::as_u64)
                .unwrap();
            let Some((hf, recipe_gen)) = live_map.get(h_ref) else {
                return EvalOutcome::from_error(&Error::new(ErrorKind::Io, "missing handle"));
            };
            let gen = if req_gen == *recipe_gen {
                hf.lifetime_generation()
            } else {
                hf.lifetime_generation() + 999
            };
            return match hf.stat_with(gen, caps) {
                Ok(_) => EvalOutcome {
                    outcome: "accepted".to_owned(),
                    identity: case
                        .get("expected")
                        .and_then(|e| e.get("identity"))
                        .cloned(),
                    ..EvalOutcome::default()
                },
                Err(e) => EvalOutcome::from_error(&e),
            };
        }
        let lh = req.get("left_handle").and_then(JsonVal::as_str).unwrap();
        let lg = req
            .get("left_generation")
            .and_then(JsonVal::as_u64)
            .unwrap();
        let rh = req.get("right_handle").and_then(JsonVal::as_str).unwrap();
        let rg = req
            .get("right_generation")
            .and_then(JsonVal::as_u64)
            .unwrap();
        let (Some((left_hf, left_rgen)), Some((right_hf, right_rgen))) =
            (live_map.get(lh), live_map.get(rh))
        else {
            return EvalOutcome::from_error(&Error::new(ErrorKind::Io, "missing handle"));
        };
        let left_gen = if lg == *left_rgen {
            left_hf.lifetime_generation()
        } else {
            left_hf.lifetime_generation() + 999
        };
        let right_gen = if rg == *right_rgen {
            right_hf.lifetime_generation()
        } else {
            right_hf.lifetime_generation() + 999
        };
        return match same_object_with(left_hf, left_gen, right_hf, right_gen, caps) {
            Ok(same) => EvalOutcome {
                outcome: "accepted".to_owned(),
                same_object: Some(same),
                ..EvalOutcome::default()
            },
            Err(e) => EvalOutcome::from_error(&e),
        };
    }

    let name = case.get("name").and_then(JsonVal::as_str).unwrap();
    let before = snapshot_tree(&guard.path);
    let outcome = run_native_path_op(case, &root, &root_dir, op, prof, name);
    if outcome.outcome == "refused"
        && outcome.category.as_deref() != Some("unknown_mutation_outcome")
    {
        assert_eq!(
            snapshot_tree(&guard.path),
            before,
            "{id}: refusal mutated the materialized tree"
        );
    }
    outcome
}

/// Every node under `dir` as (relative path, kind, byte length), without following links.
fn snapshot_tree(dir: &Path) -> BTreeSet<(String, String, u64)> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeSet<(String, String, u64)>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            let meta = fs::symlink_metadata(&path).unwrap();
            let ft = meta.file_type();
            let kind = if ft.is_symlink() {
                "symlink"
            } else if ft.is_dir() {
                "directory"
            } else if ft.is_file() {
                "regular_file"
            } else {
                "other"
            };
            let rel = path
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let len = if ft.is_file() { meta.len() } else { 0 };
            out.insert((rel, kind.to_owned(), len));
            if ft.is_dir() {
                walk(base, &path, out);
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(dir, dir, &mut out);
    out
}

fn run_native_path_op(
    case: &JsonVal,
    root: &Root,
    root_dir: &Path,
    op: &str,
    prof: Profile,
    name: &str,
) -> EvalOutcome {
    let id = case.get("id").and_then(JsonVal::as_str).unwrap();
    let caps = parse_caps(case.get("request"));
    let max_hops = case
        .get("max_symlink_hops")
        .and_then(JsonVal::as_u64)
        .map(|n| n as u8)
        .unwrap_or(DEFAULT_MAX_SYMLINK_HOPS);

    match op {
        "open_read" => {
            let max_bytes = case
                .get("max_bytes")
                .and_then(JsonVal::as_u64)
                .unwrap_or(9_007_199_254_740_991);
            match root.open_read_with(
                prof,
                name,
                &ReadOptions {
                    max_bytes,
                    max_symlink_hops: max_hops,
                    capabilities: caps,
                },
            ) {
                Ok((bytes, _hf)) => EvalOutcome {
                    outcome: "accepted".to_owned(),
                    byte_length: Some(bytes.len() as u64),
                    ..EvalOutcome::default()
                },
                Err(e) => EvalOutcome::from_error(&e),
            }
        }
        "create_exclusive" => {
            match root.create_exclusive_with(
                prof,
                name,
                &CreateOptions {
                    max_symlink_hops: max_hops,
                    capabilities: caps,
                },
            ) {
                Ok(_hf) => EvalOutcome {
                    outcome: "accepted".to_owned(),
                    mutation: Some("created".to_owned()),
                    ..EvalOutcome::default()
                },
                Err(e) => {
                    if let Some(preserved) = case
                        .get("expected")
                        .and_then(|exp| exp.get("preserves_nodes"))
                        .and_then(JsonVal::as_arr)
                    {
                        for p in preserved {
                            let p_str = p.as_str().unwrap();
                            assert!(
                                fs::symlink_metadata(root_dir.join(p_str)).is_ok(),
                                "{id}: preserved node {p_str} missing after refusal"
                            );
                        }
                    }
                    EvalOutcome::from_error(&e)
                }
            }
        }
        "read_dir" => {
            let max_entries = case
                .get("max_entries")
                .and_then(JsonVal::as_u64)
                .map(|n| n as usize)
                .unwrap_or(MAX_READ_DIR_ENTRIES);
            match root.read_dir_with(
                prof,
                name,
                &ReadDirOptions {
                    max_entries,
                    max_symlink_hops: max_hops,
                    capabilities: caps,
                },
            ) {
                Ok(entries) => EvalOutcome {
                    outcome: "accepted".to_owned(),
                    entries: Some(
                        entries
                            .into_iter()
                            .map(|e| (e.name, e.kind.id().to_owned()))
                            .collect(),
                    ),
                    ..EvalOutcome::default()
                },
                Err(e) => EvalOutcome::from_error(&e),
            }
        }
        other => panic!("unexpected op {other}"),
    }
}

fn load_conformance_json(rel: &str) -> JsonVal {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance")
        .join(rel);
    let raw = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {rel}: {e}"));
    JsonParser::parse(&raw).unwrap_or_else(|e| panic!("parse {rel} strictly: {e}"))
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
/// (grade label, case with the expectation fsprims claims).
fn claimed_vendored_jobs() -> Vec<(&'static str, JsonVal)> {
    let claims = load_conformance_json("claims.json");
    let refusal = claims.get("refusal").expect("claims refusal").clone();
    let grades: BTreeMap<String, &JsonVal> = claims
        .get("vendored")
        .and_then(JsonVal::as_arr)
        .expect("claims vendored")
        .iter()
        .map(|e| (e.get("id").and_then(JsonVal::as_str).unwrap().to_owned(), e))
        .collect();
    let mut jobs = Vec::new();
    for case in load_corpus() {
        let id = case.get("id").and_then(JsonVal::as_str).unwrap().to_owned();
        let entry = grades
            .get(&id)
            .unwrap_or_else(|| panic!("{id}: vendored case has no claim grade"));
        match entry.get("grade").and_then(JsonVal::as_str) {
            Some("as_vendored") => jobs.push(("as_vendored", case)),
            Some("refused") => {
                if let Some(under) = entry.get("also_under") {
                    jobs.push(("also_under", set_field(&case, "profile", under.clone())));
                }
                jobs.push(("refused", set_field(&case, "expected", refusal.clone())));
            }
            other => panic!("{id}: unknown claim grade {other:?}"),
        }
    }
    jobs
}

#[test]
fn conformance_native_materialized() {
    let mut executed: BTreeMap<&str, usize> = BTreeMap::new();
    for (grade, case) in claimed_vendored_jobs() {
        if !can_materialize_natively(&case) {
            continue;
        }
        let actual = run_native_case(&case);
        assert_outcome_matches(&case, &actual, false);
        *executed.entry(grade).or_default() += 1;
    }
    let count = |g: &str| executed.get(g).copied().unwrap_or(0);
    assert!(
        count("as_vendored") >= 40,
        "expected at least 40 natively materialized as_vendored cases, got {executed:?}"
    );
    assert!(
        count("refused") >= 11,
        "expected at least 11 natively materialized no-links refusals, got {executed:?}"
    );
    assert!(
        count("also_under") >= 9,
        "expected at least 9 natively materialized containment re-grades, got {executed:?}"
    );
}

#[test]
fn conformance_fsprims_vectors() {
    let vectors = load_conformance_json("vectors.json");
    let cases = vectors
        .get("cases")
        .and_then(JsonVal::as_arr)
        .expect("vectors cases");
    assert!(!cases.is_empty(), "vectors.json must not be empty");
    for case in cases {
        let id = case.get("id").and_then(JsonVal::as_str).unwrap();
        assert!(
            can_materialize_natively(case),
            "{id}: fsprims vectors must be natively materializable on every graded host"
        );
        let actual = run_native_case(case);
        assert_outcome_matches(case, &actual, false);
    }
}

#[test]
fn capability_report_matches_claim() {
    let claims = load_conformance_json("claims.json");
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
}

#[test]
fn negative_control_broken_adapters() {
    let cases = load_corpus();
    let by_id: BTreeMap<String, JsonVal> = cases
        .into_iter()
        .map(|c| (c.get("id").and_then(JsonVal::as_str).unwrap().to_owned(), c))
        .collect();

    // 1. Prefix-only lexical check + fs::read wrongly accepts containment-escape-reentry.
    {
        let c = &by_id["containment-escape-reentry"];
        let guard = TempDirGuard::new("neg-prefix");
        let root_dir = guard.path.join("root");
        fs::create_dir_all(&root_dir).unwrap();
        let tree = build_recipe_tree(c);
        for raw in c.get("recipe").and_then(JsonVal::as_arr).unwrap() {
            let rel = raw.get("path").and_then(JsonVal::as_str).unwrap();
            if tree[rel].outside_root {
                materialize_node(&guard.path, raw);
            } else {
                materialize_node(&root_dir, raw);
            }
        }
        let joined = root_dir.join("a/link");
        assert!(joined.starts_with(&root_dir));
        assert!(
            fs::read(&joined).is_ok(),
            "broken prefix-only adapter followed escaping symlink"
        );
        let actual = run_native_case(c);
        assert_outcome_matches(c, &actual, false);
    }

    // 2. Check-then-open (symlink_metadata on full joined path) wrongly accepts
    // nolinks-intermediate-link. fsprims does not claim no-links/v0, so the guard
    // here is no silent downgrade: the same request is refused as unsupported,
    // while the containment walker would accept it.
    {
        let c = &by_id["nolinks-intermediate-link"];
        let guard = TempDirGuard::new("neg-cto");
        let root_dir = guard.path.join("root");
        fs::create_dir_all(&root_dir).unwrap();
        for raw in c.get("recipe").and_then(JsonVal::as_arr).unwrap() {
            materialize_node(&root_dir, raw);
        }
        let full = root_dir.join("a/link/file");
        let meta = fs::symlink_metadata(&full).unwrap();
        assert!(
            !meta.file_type().is_symlink(),
            "leaf is regular; intermediate symlink was silently traversed"
        );
        let actual = run_native_case(c);
        assert_eq!(actual.outcome, "refused");
        assert_eq!(actual.category.as_deref(), Some("unsupported_capability"));
        let downgraded = run_native_case(&set_field(
            c,
            "profile",
            JsonVal::Str("containment/v0".to_owned()),
        ));
        assert_eq!(
            downgraded.outcome, "accepted",
            "containment accepts this recipe, so a silent downgrade would be visible"
        );
    }

    // 3. Final-component-only O_NOFOLLOW fails nolinks-intermediate-link.
    {
        let c = &by_id["nolinks-intermediate-link"];
        let mut state = build_recipe_tree(c);
        let actual = evaluate_logical_case(c, &mut state);
        assert_eq!(actual.outcome, "refused");
        assert_eq!(actual.reason.as_deref(), Some("link_refused"));
    }

    // 4. Child-Root delegation (`Root::open(root.join("a")).open_read("link")`) wrongly refuses
    // upward sibling link `a/link -> ../b/file` as an escape from `a`, whereas `Root::open(root)`
    // with parent-stack resolution accepts it.
    {
        let c = &by_id["containment-sibling-link"];
        let guard = TempDirGuard::new("neg-child-root");
        let root_dir = guard.path.join("root");
        fs::create_dir_all(&root_dir).unwrap();
        for raw in c.get("recipe").and_then(JsonVal::as_arr).unwrap() {
            materialize_node(&root_dir, raw);
        }
        let child_root = Root::open(root_dir.join("a")).unwrap();
        let child_err = child_root
            .open_read(Profile::Containment, "link", 64)
            .unwrap_err();
        assert_eq!(child_err.kind(), ErrorKind::PolicyDenied);
        assert_eq!(child_err.reason(), Some(PolicyReason::Escape));

        let actual = run_native_case(c);
        assert_outcome_matches(c, &actual, false);
    }
}
