// SPDX-License-Identifier: MIT OR Apache-2.0

package root_test

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/3leaps/fsprims/root"
)

type corpusFile struct {
	Schema  string       `json:"$schema"`
	Version string       `json:"version"`
	Cases   []corpusCase `json:"cases"`
}

type corpusCase struct {
	ID              string  `json:"id"`
	Operation       string  `json:"operation"`
	Profile         string  `json:"profile"`
	Name            string  `json:"name"`
	MaxBytes        *uint64 `json:"max_bytes,omitempty"`
	MaxEntries      *int    `json:"max_entries,omitempty"`
	MaxDepth        *int    `json:"max_depth,omitempty"`
	MaxSymlinkHops  *int    `json:"max_symlink_hops,omitempty"`
	IncludeIdentity bool    `json:"include_identity,omitempty"`
	Metadata        bool    `json:"metadata,omitempty"`
	// ExpectedDirectoryIdentity is read_dir's expected_directory_identity.
	ExpectedDirectoryIdentity map[string]interface{} `json:"expected_directory_identity,omitempty"`
	Request                   *requestCapsRaw        `json:"request,omitempty"`
	AccessRequest             *accessReqRaw          `json:"access_request,omitempty"`
	Runtime                   *runtimeRaw            `json:"runtime,omitempty"`
	Recipe                    []recipeNode           `json:"recipe"`
	Expected                  expectedRaw            `json:"expected"`
}

type requestCapsRaw struct {
	NoXdev    bool   `json:"no_xdev"`
	Adversary string `json:"adversary"`
}

type accessReqRaw struct {
	Contract           string                 `json:"contract"`
	Operation          string                 `json:"operation"`
	Capabilities       requestCapsRaw         `json:"capabilities"`
	RootRef            string                 `json:"root_ref,omitempty"`
	ExpectedIdentity   map[string]interface{} `json:"expected_identity,omitempty"`
	Handle             string                 `json:"handle,omitempty"`
	LifetimeGeneration int                    `json:"lifetime_generation,omitempty"`
	LeftHandle         string                 `json:"left_handle,omitempty"`
	LeftGeneration     int                    `json:"left_generation,omitempty"`
	RightHandle        string                 `json:"right_handle,omitempty"`
	RightGeneration    int                    `json:"right_generation,omitempty"`
}

type runtimeRaw struct {
	NoXdevAvailable  *bool            `json:"no_xdev_available,omitempty"`
	KernelAtomic     *bool            `json:"kernel_atomic,omitempty"`
	FaultAfterCreate bool             `json:"fault_after_create,omitempty"`
	ReplaceOnDescent []recipeNode     `json:"replace_on_descent,omitempty"`
	RootBindings     []rootBindingRaw `json:"root_bindings,omitempty"`
	LiveHandles      []liveHandleRaw  `json:"live_handles,omitempty"`
	// RootFSRefusedOps are the operations the root's filesystem type refuses.
	RootFSRefusedOps []string `json:"root_fs_refused_ops,omitempty"`
	// MountFSRefusedOps are, per mount_boundary path, the operations that
	// mounted filesystem's type refuses.
	MountFSRefusedOps []mountFSRefusedRaw `json:"mount_fs_refused_ops,omitempty"`
	// WalkEntryIdentitySupported is whether a walk can report entry identity.
	WalkEntryIdentitySupported bool `json:"walk_entry_identity_supported,omitempty"`
	// ReadDirEntryMetadataSupported is whether read_dir can report entry
	// metadata (metadata: true).
	ReadDirEntryMetadataSupported bool `json:"read_dir_entry_metadata_supported,omitempty"`
	// RootIdentity is the held root's symbolic identity (the parent identity
	// of a direct child).
	RootIdentity map[string]interface{} `json:"root_identity,omitempty"`
	// PreOpen is an open_regular acquired before Mutations are applied.
	PreOpen   *preOpenRaw   `json:"pre_open,omitempty"`
	Mutations []mutationRaw `json:"mutations,omitempty"`
}

type preOpenRaw struct {
	Name    string `json:"name"`
	Profile string `json:"profile"`
}

// mutationRaw is one step applied while the pre_open handle is held: rename
// (from, to), mkdir (path, identity, mtime) or hardlink (target, path).
type mutationRaw struct {
	Op       string                 `json:"op"`
	From     string                 `json:"from,omitempty"`
	To       string                 `json:"to,omitempty"`
	Path     string                 `json:"path,omitempty"`
	Target   string                 `json:"target,omitempty"`
	Identity map[string]interface{} `json:"identity,omitempty"`
	Mtime    *mtimeRaw              `json:"mtime,omitempty"`
}

// mtimeRaw is the contract mtime shape.
type mtimeRaw struct {
	Seconds     string `json:"seconds"`
	Nanoseconds int64  `json:"nanoseconds"`
}

func mtimeOf(m root.Mtime) *mtimeRaw {
	return &mtimeRaw{Seconds: strconv.FormatInt(m.Seconds, 10), Nanoseconds: int64(m.Nanoseconds)}
}

// heldMetadataRaw is a live handle's symbolic stat metadata.
type heldMetadataRaw struct {
	Kind       string    `json:"kind"`
	ByteLength *uint64   `json:"byte_length,omitempty"`
	Mtime      *mtimeRaw `json:"mtime,omitempty"`
}

type mountFSRefusedRaw struct {
	Path       string   `json:"path"`
	RefusedOps []string `json:"refused_ops"`
}

type rootBindingRaw struct {
	Ref      string                 `json:"ref"`
	Path     string                 `json:"path"`
	Identity map[string]interface{} `json:"identity,omitempty"`
}

type liveHandleRaw struct {
	Handle     string                 `json:"handle"`
	Generation int                    `json:"generation"`
	Object     map[string]interface{} `json:"object"`
	Metadata   *heldMetadataRaw       `json:"metadata,omitempty"`
}

type recipeNode struct {
	Path        string  `json:"path"`
	Kind        string  `json:"kind"`
	Target      string  `json:"target,omitempty"`
	OutsideRoot bool    `json:"outside_root,omitempty"`
	ByteLength  *uint64 `json:"byte_length,omitempty"`
	// Identity is the node's observational stat identity, reported on a walk
	// entry when include_identity is requested.
	Identity map[string]interface{} `json:"identity,omitempty"`
	Mtime    *mtimeRaw              `json:"mtime,omitempty"`
}

// length is the recipe's stated byte_length, 0 when the recipe omits it.
func (n recipeNode) length() uint64 {
	if n.ByteLength == nil {
		return 0
	}
	return *n.ByteLength
}

// expectedEntry is a read_dir entry (name, kind, and identity, mtime and
// byte_length under metadata) or a walk entry (observed_path, kind, depth,
// descent, and identity when requested).
type expectedEntry struct {
	Name         string                 `json:"name,omitempty"`
	Kind         string                 `json:"kind"`
	ObservedPath []string               `json:"observed_path,omitempty"`
	Depth        int                    `json:"depth,omitempty"`
	Descent      string                 `json:"descent,omitempty"`
	Identity     map[string]interface{} `json:"identity,omitempty"`
	Mtime        *mtimeRaw              `json:"mtime,omitempty"`
	ByteLength   *uint64                `json:"byte_length,omitempty"`
}

type expectedRaw struct {
	Outcome        string                 `json:"outcome"`
	Category       string                 `json:"category,omitempty"`
	Reason         string                 `json:"reason,omitempty"`
	ResolvedPath   string                 `json:"resolved_path,omitempty"`
	ByteLength     *uint64                `json:"byte_length,omitempty"`
	Mutation       string                 `json:"mutation,omitempty"`
	Entries        []expectedEntry        `json:"entries,omitempty"`
	DepthPruned    *bool                  `json:"depth_pruned,omitempty"`
	ObservedPath   []string               `json:"observed_path,omitempty"`
	PreservesNodes []string               `json:"preserves_nodes,omitempty"`
	Identity       map[string]interface{} `json:"identity,omitempty"`
	SameObject     *bool                  `json:"same_object,omitempty"`
	Kind           string                 `json:"kind,omitempty"`
	Mtime          *mtimeRaw              `json:"mtime,omitempty"`
	ParentIdentity map[string]interface{} `json:"parent_identity,omitempty"`
	// DirectoryIdentity is read_dir's directory_identity.
	DirectoryIdentity            map[string]interface{} `json:"directory_identity,omitempty"`
	MatchesPreOpenIdentity       *bool                  `json:"matches_pre_open_identity,omitempty"`
	MatchesPreOpenParentIdentity *bool                  `json:"matches_pre_open_parent_identity,omitempty"`
}

// walkRow is one walk entry as graded: (observed_path, kind, depth, descent,
// identity). Identity is nil unless the walk requested include_identity.
// Extra holds any other field a native entry carried; it must stay empty.
type walkRow struct {
	Path     []string
	Kind     string
	Depth    int
	Descent  string
	Identity map[string]interface{}
	Extra    map[string]interface{}
}

type evalOutcome struct {
	Outcome      string
	Category     string
	Reason       string
	ResolvedPath string
	ByteLength   *uint64
	Mutation     string
	Entries      []expectedEntry
	WalkEntries  []walkRow
	DepthPruned  *bool
	ObservedPath []string
	Identity     map[string]interface{}
	SameObject   *bool
	Kind         string
	Mtime        *mtimeRaw
	// ParentIdentity and DirectoryIdentity are lookup/open_regular's
	// parent_identity and read_dir's directory_identity.
	ParentIdentity    map[string]interface{}
	DirectoryIdentity map[string]interface{}
	// MatchesPreOpen* are set when the case acquired a pre_open handle.
	MatchesPreOpenIdentity       *bool
	MatchesPreOpenParentIdentity *bool
}

func loadCorpus(t *testing.T) corpusFile {
	t.Helper()
	path := filepath.Join("..", "contract", "crucible", "schemas", "filesystem-access", "v0", "cases.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read cases.json: %v", err)
	}
	var c corpusFile
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("unmarshal cases.json: %v", err)
	}
	if len(c.Cases) == 0 {
		t.Fatal("cases.json contained 0 cases")
	}
	return c
}

func outcomeFromError(err error) evalOutcome {
	var fsErr *root.Error
	if !errors.As(err, &fsErr) || fsErr == nil {
		return evalOutcome{
			Outcome:  "refused",
			Category: string(root.ErrIo),
		}
	}
	return evalOutcome{
		Outcome:      "refused",
		Category:     string(fsErr.Kind),
		Reason:       string(fsErr.Reason),
		ObservedPath: fsErr.ObservedPath(),
	}
}

// splitPath splits a recipe path into components; "" is the root.
func splitPath(p string) []string {
	if p == "" {
		return []string{}
	}
	return strings.Split(p, "/")
}

// withObservedPath is err as a refused walk reports it: the observed path is
// attached for the categories that carry one (root.Error.ObservedPath).
func withObservedPath(err *root.Error, path []string) evalOutcome {
	out := outcomeFromError(err)
	switch err.Kind {
	case root.ErrInvalidName, root.ErrWrongType, root.ErrPolicyDenied, root.ErrIo, root.ErrNotFound:
		out.ObservedPath = append([]string{}, path...)
	}
	return out
}

func parentPath(p string) string {
	idx := strings.LastIndexByte(p, '/')
	if idx < 0 {
		return ""
	}
	return p[:idx]
}

func joinPath(cur, comp string) string {
	if cur == "" {
		return comp
	}
	return cur + "/" + comp
}

func isDirKind(kind string) bool {
	return kind == "directory" || kind == "mount_boundary"
}

func buildRecipeTree(nodes []recipeNode) map[string]recipeNode {
	tree := map[string]recipeNode{
		"": {Path: "", Kind: "directory"},
	}
	for _, n := range nodes {
		anc := parentPath(n.Path)
		if tree[anc].OutsideRoot {
			n.OutsideRoot = true
		}
		tree[n.Path] = n
	}
	return tree
}

func cloneTree(src map[string]recipeNode) map[string]recipeNode {
	out := make(map[string]recipeNode, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// fsRefusal is the filesystem-type policy a case's runtime states: the ops the
// root's filesystem refuses, and per mount_boundary path the ops that mounted
// filesystem refuses (the interpreter's _mount_fs_policy).
type fsRefusal struct {
	root   map[string]bool
	mounts map[string]map[string]bool
}

func fsRefusalOf(c corpusCase) fsRefusal {
	p := fsRefusal{root: map[string]bool{}, mounts: map[string]map[string]bool{}}
	if c.Runtime == nil {
		return p
	}
	for _, op := range c.Runtime.RootFSRefusedOps {
		p.root[op] = true
	}
	for _, m := range c.Runtime.MountFSRefusedOps {
		if _, dup := p.mounts[m.Path]; dup {
			panic(fmt.Sprintf("%s: duplicate mount_fs_refused_ops path %q", c.ID, m.Path))
		}
		ops := map[string]bool{}
		for _, op := range m.RefusedOps {
			ops[op] = true
		}
		p.mounts[m.Path] = ops
	}
	return p
}

// effective is the refused-op set for the deepest mount enclosing p (p
// itself included), else the root's (the interpreter's
// _effective_fs_refused_ops).
func (p fsRefusal) effective(path string) map[string]bool {
	for cur := path; cur != ""; cur = parentPath(cur) {
		if ops, ok := p.mounts[cur]; ok {
			return ops
		}
	}
	return p.root
}

func evaluateLogicalCase(c corpusCase, tree map[string]recipeNode) evalOutcome {
	op := root.Operation(c.Operation)
	prof := root.Profile(c.Profile)
	fsRefused := fsRefusalOf(c)
	unsupported := func() evalOutcome {
		return outcomeFromError(&root.Error{Kind: root.ErrUnsupportedCapability})
	}

	if op == root.OpStat || op == root.OpSameObject {
		req := c.AccessRequest
		table := make(map[string]liveHandleRaw)
		if c.Runtime != nil {
			for _, h := range c.Runtime.LiveHandles {
				table[h.Handle] = h
			}
		}
		lookupItem := func(ref string, gen int) (liveHandleRaw, *root.Error) {
			item, ok := table[ref]
			if !ok || item.Generation != gen {
				return liveHandleRaw{}, &root.Error{Kind: root.ErrIo}
			}
			return item, nil
		}
		lookup := func(ref string, gen int) (map[string]interface{}, *root.Error) {
			item, err := lookupItem(ref, gen)
			return item.Object, err
		}
		if op == root.OpStat {
			item, err := lookupItem(req.Handle, req.LifetimeGeneration)
			if err != nil {
				return outcomeFromError(err)
			}
			left := item.Object
			if req.Capabilities.NoXdev || req.Capabilities.Adversary == string(root.AdversaryConcurrentRenameResistant) {
				return outcomeFromError(&root.Error{Kind: root.ErrUnsupportedCapability})
			}
			if fsRefused.root[c.Operation] {
				return unsupported()
			}
			// A handle without stated metadata is a regular file of length 0
			// with mtime 0 (the interpreter's default).
			meta := heldMetadataRaw{Kind: "regular_file"}
			if item.Metadata != nil {
				meta = *item.Metadata
			}
			out := evalOutcome{Outcome: "accepted", Identity: left, Kind: meta.Kind, Mtime: orZeroMtime(meta.Mtime)}
			if meta.Kind == "regular_file" {
				n := uint64(0)
				if meta.ByteLength != nil {
					n = *meta.ByteLength
				}
				out.ByteLength = &n
			}
			return out
		}
		left, err := lookup(req.LeftHandle, req.LeftGeneration)
		if err != nil {
			return outcomeFromError(err)
		}
		right, err := lookup(req.RightHandle, req.RightGeneration)
		if err != nil {
			return outcomeFromError(err)
		}
		if req.Capabilities.NoXdev || req.Capabilities.Adversary == string(root.AdversaryConcurrentRenameResistant) {
			return outcomeFromError(&root.Error{Kind: root.ErrUnsupportedCapability})
		}
		if fsRefused.root[c.Operation] {
			return unsupported()
		}
		if left["kind"] != right["kind"] {
			return outcomeFromError(&root.Error{Kind: root.ErrUnsupportedCapability})
		}
		same := reflect.DeepEqual(left, right)
		return evalOutcome{Outcome: "accepted", SameObject: &same}
	}

	if op == root.OpOpenRoot {
		req := c.AccessRequest
		bindings := make(map[string]rootBindingRaw)
		if c.Runtime != nil {
			for _, b := range c.Runtime.RootBindings {
				bindings[b.Ref] = b
			}
		}
		binding, ok := bindings[req.RootRef]
		if !ok {
			return outcomeFromError(&root.Error{Kind: root.ErrIo})
		}
		if req.Capabilities.NoXdev || req.Capabilities.Adversary == string(root.AdversaryConcurrentRenameResistant) {
			return outcomeFromError(&root.Error{Kind: root.ErrUnsupportedCapability})
		}
		// The root's filesystem refuses open_root, or refuses the stat an
		// expected-identity check needs.
		if fsRefused.root[c.Operation] || (req.ExpectedIdentity != nil && fsRefused.root["stat"]) {
			return unsupported()
		}
		node, ok := tree[binding.Path]
		if !ok {
			return outcomeFromError(&root.Error{Kind: root.ErrNotFound})
		}
		switch node.Kind {
		case "symlink":
			return outcomeFromError(&root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonLinkRefused})
		case "fifo":
			return outcomeFromError(&root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonSpecialFile})
		default:
			if !isDirKind(node.Kind) {
				return outcomeFromError(&root.Error{Kind: root.ErrWrongType})
			}
		}
		if req.ExpectedIdentity != nil {
			// No observed identity is an unavailable identity, never a mismatch.
			if binding.Identity == nil {
				return unsupported()
			}
			if !reflect.DeepEqual(binding.Identity, req.ExpectedIdentity) {
				return outcomeFromError(&root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonIdentityMismatch})
			}
		}
		return evalOutcome{Outcome: "accepted", ResolvedPath: binding.Path}
	}

	// Path-based operations: use root.AdmittedComponents to exercise our real lexical grammar.
	components, err := root.AdmittedComponents(c.Name, prof, false)
	if err != nil {
		return outcomeFromError(err)
	}
	if last := components[len(components)-1]; op == root.OpLookup && (last == "." || last == "..") {
		return outcomeFromError(&root.Error{Kind: root.ErrInvalidName})
	}
	var reqCaps requestCapsRaw
	if c.Request != nil {
		reqCaps = *c.Request
	}
	if reqCaps.Adversary == string(root.AdversaryConcurrentRenameResistant) {
		return outcomeFromError(&root.Error{Kind: root.ErrUnsupportedCapability})
	}
	noXdevAvail := false
	if c.Runtime != nil && c.Runtime.NoXdevAvailable != nil {
		noXdevAvail = *c.Runtime.NoXdevAvailable
	}
	if reqCaps.NoXdev && !noXdevAvail {
		return outcomeFromError(&root.Error{Kind: root.ErrUnsupportedCapability})
	}
	// open_regular and lookup are refused by the type of the filesystem the
	// parent and leaf are on, not the root's alone.
	if fsRefused.root[c.Operation] && op != root.OpOpenRegular && op != root.OpLookup {
		return unsupported()
	}
	maxHops := root.DefaultMaxSymlinkHops
	if c.MaxSymlinkHops != nil {
		maxHops = *c.MaxSymlinkHops
	}

	walk := func(parts []string) (string, error) {
		pending := append([]string(nil), parts...)
		current := ""
		hops := 0
		for len(pending) > 0 {
			curNode := tree[current]
			if !isDirKind(curNode.Kind) {
				return "", &root.Error{Kind: root.ErrWrongType}
			}
			if curNode.OutsideRoot {
				return "", &root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonEscape}
			}
			comp := pending[0]
			pending = pending[1:]
			if comp == "." {
				continue
			}
			if comp == ".." {
				if current == "" {
					return "", &root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonEscape}
				}
				current = parentPath(current)
				continue
			}
			nextPath := joinPath(current, comp)
			node, ok := tree[nextPath]
			if !ok {
				return "", &root.Error{Kind: root.ErrNotFound}
			}
			if node.OutsideRoot {
				return "", &root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonEscape}
			}
			if reqCaps.NoXdev && node.Kind == "mount_boundary" {
				return "", &root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonCrossDevice}
			}
			if node.Kind == "symlink" {
				if prof == root.ProfileNoLinks {
					return "", &root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonLinkRefused}
				}
				if hops >= maxHops {
					return "", &root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonHopLimit}
				}
				hops++
				targetParts, admErr := root.AdmittedComponents(node.Target, prof, true)
				if admErr != nil {
					return "", admErr
				}
				pending = append(targetParts, pending...)
				continue
			}
			if node.Kind == "fifo" {
				return "", &root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonSpecialFile}
			}
			current = nextPath
		}
		return current, nil
	}

	dirIdentity := func(dir string) map[string]interface{} {
		if dir == "" {
			if c.Runtime == nil {
				return nil
			}
			return c.Runtime.RootIdentity
		}
		return tree[dir].Identity
	}
	isMount := func(p string) bool {
		_, ok := fsRefused.mounts[p]
		return ok
	}
	if op == root.OpLookup {
		return evaluateLogicalLookup(c, tree, components, walk, dirIdentity, isMount, fsRefused, reqCaps.NoXdev)
	}
	if op == root.OpOpenRegular {
		return evaluateLogicalOpenRegular(c, tree, components, maxHops, dirIdentity, isMount, fsRefused, reqCaps.NoXdev)
	}
	runtimeOf := c.Runtime
	if runtimeOf == nil {
		runtimeOf = &runtimeRaw{}
	}
	// Capability selection precedes resolution.
	if op == root.OpReadDir && c.Metadata && !runtimeOf.ReadDirEntryMetadataSupported {
		return unsupported()
	}
	if op == root.OpWalk && c.IncludeIdentity && !runtimeOf.WalkEntryIdentitySupported {
		return unsupported()
	}

	if op == root.OpCreateExclusive {
		dirPath, walkErr := walk(components[:len(components)-1])
		if walkErr != nil {
			return outcomeFromError(walkErr)
		}
		if !isDirKind(tree[dirPath].Kind) {
			return outcomeFromError(&root.Error{Kind: root.ErrWrongType})
		}
		// The parent's filesystem refuses the create: refused before mutation.
		if fsRefused.effective(dirPath)[c.Operation] {
			return unsupported()
		}
		leaf := components[len(components)-1]
		target := joinPath(dirPath, leaf)
		if leaf == "." || leaf == ".." {
			return outcomeFromError(&root.Error{Kind: root.ErrAlreadyExists})
		}
		if _, exists := tree[target]; exists {
			return outcomeFromError(&root.Error{Kind: root.ErrAlreadyExists})
		}
		tree[target] = recipeNode{Path: target, Kind: "regular_file"}
		if c.Runtime != nil && c.Runtime.FaultAfterCreate {
			return outcomeFromError(&root.Error{Kind: root.ErrUnknownMutationOutcome})
		}
		return evalOutcome{
			Outcome:      "accepted",
			ResolvedPath: target,
			Mutation:     "created",
		}
	}

	resolved, walkErr := walk(components)
	if walkErr != nil {
		return outcomeFromError(walkErr)
	}
	if fsRefused.effective(resolved)[c.Operation] {
		return unsupported()
	}
	node := tree[resolved]
	if op == root.OpWalk {
		return evaluateLogicalWalk(c, tree, resolved, reqCaps.NoXdev, fsRefused)
	}
	if op == root.OpReadDir {
		if !isDirKind(node.Kind) {
			return outcomeFromError(&root.Error{Kind: root.ErrWrongType})
		}
		var dirID map[string]interface{}
		if c.Metadata || c.ExpectedDirectoryIdentity != nil {
			if fsRefused.effective(resolved)["stat"] {
				return unsupported()
			}
			if dirID = dirIdentity(resolved); dirID == nil {
				return unsupported()
			}
			if c.ExpectedDirectoryIdentity != nil && !reflect.DeepEqual(dirID, c.ExpectedDirectoryIdentity) {
				return outcomeFromError(&root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonIdentityMismatch})
			}
		}
		maxEntries := root.MaxReadDirEntries
		if c.MaxEntries != nil {
			maxEntries = *c.MaxEntries
		}
		keys := make([]string, 0, len(tree))
		for k := range tree {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var entries []expectedEntry
		for _, k := range keys {
			if k == "" || parentPath(k) != resolved || tree[k].OutsideRoot {
				continue
			}
			entryName := k
			if idx := strings.LastIndexByte(k, '/'); idx >= 0 {
				entryName = k[idx+1:]
			}
			if obsErr := root.ValidateObservedEntryName(entryName); obsErr != nil {
				return outcomeFromError(obsErr)
			}
			kind := tree[k].Kind
			switch kind {
			case "mount_boundary":
				kind = "directory"
			case "fifo":
				kind = "other"
			}
			entry := expectedEntry{Name: entryName, Kind: kind}
			if c.Metadata {
				if reqCaps.NoXdev && tree[k].Kind == "mount_boundary" {
					return outcomeFromError(&root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonCrossDevice})
				}
				if fsRefused.effective(k)["stat"] || tree[k].Identity == nil {
					return unsupported()
				}
				entry.Identity = tree[k].Identity
				entry.Mtime = orZeroMtime(tree[k].Mtime)
				if kind == "regular_file" {
					n := tree[k].length()
					entry.ByteLength = &n
				}
			}
			entries = append(entries, entry)
			if len(entries) > maxEntries {
				return outcomeFromError(&root.Error{Kind: root.ErrBoundExceeded})
			}
		}
		if entries == nil {
			entries = []expectedEntry{}
		}
		return evalOutcome{
			Outcome:           "accepted",
			ResolvedPath:      resolved,
			Entries:           entries,
			DirectoryIdentity: dirID,
		}
	}

	if node.Kind != "regular_file" {
		return outcomeFromError(&root.Error{Kind: root.ErrWrongType})
	}
	maxBytes := uint64(root.DefaultMaxBytes)
	if c.MaxBytes != nil {
		maxBytes = *c.MaxBytes
	}
	if node.length() > maxBytes {
		return outcomeFromError(&root.Error{Kind: root.ErrBoundExceeded})
	}
	length := node.length()
	return evalOutcome{
		Outcome:      "accepted",
		ResolvedPath: resolved,
		ByteLength:   &length,
	}
}

// orZeroMtime is m, or the interpreter's default mtime (0 s, 0 ns).
func orZeroMtime(m *mtimeRaw) *mtimeRaw {
	if m == nil {
		return &mtimeRaw{Seconds: "0"}
	}
	out := *m
	return &out
}

// observedKindOf is the kind an entry of recipe kind k is observed as.
func observedKindOf(k string) string {
	switch k {
	case "mount_boundary":
		return "directory"
	case "fifo":
		return "other"
	}
	return k
}

// evaluateLogicalLookup is the contract's lookup: the parent is resolved like
// a read_dir directory, then the final component is observed without
// following it, in the interpreter's check order.
func evaluateLogicalLookup(c corpusCase, tree map[string]recipeNode, components []string,
	walk func([]string) (string, error), dirIdentity func(string) map[string]interface{},
	isMount func(string) bool, fsRefused fsRefusal, noXdev bool) evalOutcome {
	unsupported := outcomeFromError(&root.Error{Kind: root.ErrUnsupportedCapability})
	parentDir, err := walk(components[:len(components)-1])
	if err != nil {
		return outcomeFromError(err)
	}
	if !isDirKind(tree[parentDir].Kind) {
		return outcomeFromError(&root.Error{Kind: root.ErrWrongType})
	}
	if fsRefused.effective(parentDir)["stat"] {
		return unsupported
	}
	parentID := dirIdentity(parentDir)
	if parentID == nil {
		return unsupported
	}
	target := joinPath(parentDir, components[len(components)-1])
	if !isMount(target) && fsRefused.effective(parentDir)["lookup"] {
		return unsupported
	}
	node, ok := tree[target]
	if !ok {
		return outcomeFromError(&root.Error{Kind: root.ErrNotFound})
	}
	prof := root.Profile(c.Profile)
	switch {
	case node.OutsideRoot:
		return outcomeFromError(&root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonEscape})
	case noXdev && node.Kind == "mount_boundary":
		return outcomeFromError(&root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonCrossDevice})
	case node.Kind == "symlink" && prof == root.ProfileNoLinks:
		return outcomeFromError(&root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonLinkRefused})
	case node.Kind == "reparse_point" && prof == root.ProfileNoLinks:
		return outcomeFromError(&root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonReparseRefused})
	}
	if leafRefused := fsRefused.effective(target); leafRefused["lookup"] || leafRefused["stat"] {
		return unsupported
	}
	if node.Identity == nil {
		return unsupported
	}
	out := evalOutcome{
		Outcome:        "accepted",
		ResolvedPath:   target,
		Kind:           observedKindOf(node.Kind),
		Identity:       node.Identity,
		Mtime:          orZeroMtime(node.Mtime),
		ParentIdentity: parentID,
	}
	if out.Kind == "regular_file" {
		n := node.length()
		out.ByteLength = &n
	}
	return out
}

// evaluateLogicalOpenRegular is the contract's open_regular: open_read's
// resolution, where a final link under containment/v0 is expanded and the
// parent is the directory holding the resolved regular file, in the
// interpreter's check order.
func evaluateLogicalOpenRegular(c corpusCase, tree map[string]recipeNode, components []string, maxHops int,
	dirIdentity func(string) map[string]interface{}, isMount func(string) bool, fsRefused fsRefusal, noXdev bool) evalOutcome {
	refuse := func(kind root.ErrorKind, reason root.PolicyReason) evalOutcome {
		return outcomeFromError(&root.Error{Kind: kind, Reason: reason})
	}
	prof := root.Profile(c.Profile)
	pending := append([]string(nil), components...)
	current, hops := "", 0
	for {
		if !isDirKind(tree[current].Kind) {
			return refuse(root.ErrWrongType, "")
		}
		if tree[current].OutsideRoot {
			return refuse(root.ErrPolicyDenied, root.ReasonEscape)
		}
		if len(pending) == 0 {
			return refuse(root.ErrWrongType, "")
		}
		if len(pending) > 1 || pending[0] == "." || pending[0] == ".." {
			comp := pending[0]
			pending = pending[1:]
			switch comp {
			case ".":
				continue
			case "..":
				if current == "" {
					return refuse(root.ErrPolicyDenied, root.ReasonEscape)
				}
				current = parentPath(current)
				continue
			}
			next := joinPath(current, comp)
			node, ok := tree[next]
			switch {
			case !ok:
				return refuse(root.ErrNotFound, "")
			case node.OutsideRoot:
				return refuse(root.ErrPolicyDenied, root.ReasonEscape)
			case noXdev && node.Kind == "mount_boundary":
				return refuse(root.ErrPolicyDenied, root.ReasonCrossDevice)
			case node.Kind == "symlink":
				if prof == root.ProfileNoLinks {
					return refuse(root.ErrPolicyDenied, root.ReasonLinkRefused)
				}
				if hops >= maxHops {
					return refuse(root.ErrPolicyDenied, root.ReasonHopLimit)
				}
				hops++
				parts, admErr := root.AdmittedComponents(node.Target, prof, true)
				if admErr != nil {
					return outcomeFromError(admErr)
				}
				pending = append(parts, pending...)
				continue
			case node.Kind == "fifo":
				return refuse(root.ErrPolicyDenied, root.ReasonSpecialFile)
			}
			current = next
			continue
		}
		target := joinPath(current, pending[0])
		candidate, exists := tree[target]
		if prof == root.ProfileContainment && exists && !candidate.OutsideRoot && candidate.Kind == "symlink" {
			if hops >= maxHops {
				return refuse(root.ErrPolicyDenied, root.ReasonHopLimit)
			}
			hops++
			parts, admErr := root.AdmittedComponents(candidate.Target, prof, true)
			if admErr != nil {
				return outcomeFromError(admErr)
			}
			pending = parts
			continue
		}
		parentRefused := fsRefused.effective(current)
		if parentRefused["stat"] {
			return refuse(root.ErrUnsupportedCapability, "")
		}
		parentID := dirIdentity(current)
		if parentID == nil {
			return refuse(root.ErrUnsupportedCapability, "")
		}
		if !isMount(target) && parentRefused["open_regular"] {
			return refuse(root.ErrUnsupportedCapability, "")
		}
		switch {
		case !exists:
			return refuse(root.ErrNotFound, "")
		case candidate.OutsideRoot:
			return refuse(root.ErrPolicyDenied, root.ReasonEscape)
		case noXdev && candidate.Kind == "mount_boundary":
			return refuse(root.ErrPolicyDenied, root.ReasonCrossDevice)
		case candidate.Kind == "symlink":
			return refuse(root.ErrPolicyDenied, root.ReasonLinkRefused)
		case candidate.Kind == "reparse_point":
			return refuse(root.ErrPolicyDenied, root.ReasonReparseRefused)
		}
		if leafRefused := fsRefused.effective(target); leafRefused["open_regular"] || leafRefused["stat"] {
			return refuse(root.ErrUnsupportedCapability, "")
		}
		if candidate.Kind == "fifo" {
			return refuse(root.ErrPolicyDenied, root.ReasonSpecialFile)
		}
		if candidate.Kind != "regular_file" {
			return refuse(root.ErrWrongType, "")
		}
		if candidate.Identity == nil {
			return refuse(root.ErrUnsupportedCapability, "")
		}
		n := candidate.length()
		return evalOutcome{
			Outcome:        "accepted",
			ResolvedPath:   target,
			Identity:       candidate.Identity,
			ByteLength:     &n,
			Mtime:          orZeroMtime(candidate.Mtime),
			ParentIdentity: parentID,
		}
	}
}

// applyLogicalMutations applies a case's runtime.mutations to the recipe
// tree: rename moves a node and its descendants, mkdir adds a directory, and
// hardlink adds a second name for a regular file (same identity).
func applyLogicalMutations(t *testing.T, tree map[string]recipeNode, steps []mutationRaw) {
	t.Helper()
	for _, m := range steps {
		switch m.Op {
		case "rename":
			moved := map[string]recipeNode{}
			for k, n := range tree {
				if k == m.From || strings.HasPrefix(k, m.From+"/") {
					delete(tree, k)
					nk := m.To + k[len(m.From):]
					n.Path = nk
					moved[nk] = n
				}
			}
			if len(moved) == 0 {
				t.Fatalf("rename source %q missing", m.From)
			}
			for k, n := range moved {
				tree[k] = n
			}
		case "mkdir":
			if _, exists := tree[m.Path]; exists {
				t.Fatalf("mkdir destination %q exists", m.Path)
			}
			tree[m.Path] = recipeNode{Path: m.Path, Kind: "directory", Identity: m.Identity, Mtime: m.Mtime}
		case "hardlink":
			n, ok := tree[m.Target]
			if !ok || n.Kind != "regular_file" {
				t.Fatalf("hardlink target %q is not a regular file", m.Target)
			}
			n.Path = m.Path
			tree[m.Path] = n
		default:
			t.Fatalf("unknown mutation op %q", m.Op)
		}
	}
}

// preOpenLogical acquires c's pre_open handle (an open_regular in the same
// tree) and applies c's mutations, returning the pre_open result, or nil
// when c has no pre_open.
func preOpenLogical(t *testing.T, c corpusCase, tree map[string]recipeNode) *evalOutcome {
	t.Helper()
	if c.Runtime == nil || c.Runtime.PreOpen == nil {
		if c.Runtime != nil && len(c.Runtime.Mutations) > 0 {
			t.Fatalf("%s: mutations without pre_open", c.ID)
		}
		return nil
	}
	pre := corpusCase{ID: c.ID + ":pre_open", Operation: "open_regular", Profile: c.Runtime.PreOpen.Profile,
		Name: c.Runtime.PreOpen.Name, Runtime: &runtimeRaw{RootIdentity: c.Runtime.RootIdentity}}
	preOut := evaluateLogicalCase(pre, tree)
	if preOut.Outcome != "accepted" {
		t.Fatalf("%s: pre_open did not accept: %+v", c.ID, preOut)
	}
	applyLogicalMutations(t, tree, c.Runtime.Mutations)
	return &preOut
}

// matchPreOpen records whether out's identity and parent_identity are the
// pre_open handle's (pre); an absent field never matches.
func matchPreOpen(out *evalOutcome, preID, preParent map[string]interface{}) {
	same := out.Identity != nil && reflect.DeepEqual(out.Identity, preID)
	sameParent := out.ParentIdentity != nil && reflect.DeepEqual(out.ParentIdentity, preParent)
	out.MatchesPreOpenIdentity, out.MatchesPreOpenParentIdentity = &same, &sameParent
}

// evaluateLogicalWalk is the contract's walk over the recipe tree from the
// resolved start directory, in the interpreter's order: the children of a
// directory are observed in name order, and a directory below max_depth is
// descended as soon as it is observed (its name must be admissible), one at
// max_depth is pruned, and nothing else is opened. replace_on_descent swaps a
// node between its observation and its descent.
//
// For each observed entry the checks run in this order: name admission;
// the refusals of a required descent (replace_on_descent, no_xdev
// cross_device, then a mount whose filesystem refuses walk, or stat under
// include_identity); the entry's identity under include_identity (refused
// when its filesystem refuses stat or it has none); and only then the
// max_entries bound. Filesystem-type and identity refusals refuse the whole
// walk with unsupported_capability, no entries and no observed path; an
// include_identity walk is refused before enumeration when walk entry
// identity is unsupported or the start's filesystem refuses stat.
func evaluateLogicalWalk(c corpusCase, tree map[string]recipeNode, resolved string, noXdev bool, fsRefused fsRefusal) evalOutcome {
	if !isDirKind(tree[resolved].Kind) {
		return outcomeFromError(&root.Error{Kind: root.ErrWrongType})
	}
	unsupported := outcomeFromError(&root.Error{Kind: root.ErrUnsupportedCapability})
	includeIdentity := c.IncludeIdentity
	if includeIdentity {
		if c.Runtime == nil || !c.Runtime.WalkEntryIdentitySupported {
			return unsupported
		}
		if fsRefused.effective(resolved)["stat"] {
			return unsupported
		}
	}
	maxEntries, maxDepth := *c.MaxEntries, *c.MaxDepth
	replaced := map[string]string{}
	if c.Runtime != nil {
		for _, n := range c.Runtime.ReplaceOnDescent {
			replaced[n.Path] = n.Kind
		}
	}
	keys := make([]string, 0, len(tree))
	for k := range tree {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rows := []walkRow{}
	pruned := false

	// emit attaches the entry's identity, then applies the bound.
	emit := func(k string, row walkRow) *evalOutcome {
		if includeIdentity {
			if fsRefused.effective(k)["stat"] || tree[k].Identity == nil {
				return &unsupported
			}
			row.Identity = tree[k].Identity
		}
		rows = append(rows, row)
		if len(rows) > maxEntries {
			out := outcomeFromError(&root.Error{Kind: root.ErrBoundExceeded})
			return &out
		}
		return nil
	}

	var descend func(dir string, depth int) *evalOutcome
	descend = func(dir string, depth int) *evalOutcome {
		for _, k := range keys {
			if k == "" || parentPath(k) != dir || tree[k].OutsideRoot {
				continue
			}
			name := k[strings.LastIndexByte(k, '/')+1:]
			if err := root.ValidateObservedEntryName(name); err != nil {
				out := withObservedPath(err, splitPath(dir))
				return &out
			}
			rawKind := tree[k].Kind
			kind := rawKind
			switch rawKind {
			case "mount_boundary":
				kind = "directory"
			case "fifo":
				kind = "other"
			}
			row := walkRow{Path: splitPath(k), Kind: kind, Depth: depth, Descent: "not_applicable"}
			if kind != "directory" {
				if out := emit(k, row); out != nil {
					return out
				}
				continue
			}
			if depth == maxDepth {
				// Reporting a pruned mount point's identity observes the
				// mounted root.
				if includeIdentity && noXdev && rawKind == "mount_boundary" {
					out := withObservedPath(&root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonCrossDevice}, splitPath(k))
					return &out
				}
				pruned = true
				row.Descent = "not_descended_depth_limit"
				if out := emit(k, row); out != nil {
					return out
				}
				continue
			}
			if _, err := root.AdmittedComponents(name, root.ProfileNoLinks, false); err != nil {
				out := withObservedPath(&root.Error{Kind: root.ErrInvalidName}, splitPath(k))
				return &out
			}
			// The descent: whatever the node is now decides the refusal.
			var refusal *root.Error
			switch replaced[k] {
			case "":
			case "symlink":
				refusal = &root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonLinkRefused}
			case "fifo":
				refusal = &root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonSpecialFile}
			default:
				refusal = &root.Error{Kind: root.ErrWrongType}
			}
			if refusal == nil && noXdev && rawKind == "mount_boundary" {
				refusal = &root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonCrossDevice}
			}
			if refusal != nil {
				out := withObservedPath(refusal, splitPath(k))
				return &out
			}
			if rawKind == "mount_boundary" {
				if ops := fsRefused.mounts[k]; ops["walk"] || (includeIdentity && ops["stat"]) {
					return &unsupported
				}
			}
			row.Descent = "descended"
			if out := emit(k, row); out != nil {
				return out
			}
			if out := descend(k, depth+1); out != nil {
				return out
			}
		}
		return nil
	}
	if out := descend(resolved, 1); out != nil {
		return *out
	}
	return evalOutcome{Outcome: "accepted", ResolvedPath: resolved, WalkEntries: rows, DepthPruned: &pruned}
}

// gradeFailure is one failed grader check. check names the stage that caught
// it: outcome, category, reason, observed_path, byte_length, mutation,
// entries, depth_pruned, identity, walk_fields, same_object, resolved_path,
// preserves_nodes or snapshot.
type gradeFailure struct {
	check string
	msg   string
}

// grade collects every failed check for one job, so a negative control can
// assert which check caught a broken adapter.
type grade struct {
	id       string
	failures []gradeFailure
}

func (g *grade) fail(check, format string, args ...interface{}) {
	g.failures = append(g.failures, gradeFailure{check: check, msg: fmt.Sprintf(format, args...)})
}

func (g *grade) ok() bool { return len(g.failures) == 0 }

func (g *grade) caughtBy(check string) bool {
	for _, f := range g.failures {
		if f.check == check {
			return true
		}
	}
	return false
}

func (g *grade) String() string {
	var b strings.Builder
	b.WriteString(g.id + ":")
	for _, f := range g.failures {
		fmt.Fprintf(&b, "\n  [%s] %s", f.check, f.msg)
	}
	return b.String()
}

// sortedEntries orders entries by (name, kind). read_dir order is unspecified
// (F4), so every listing comparison is order-insensitive.
func sortedEntries(entries []expectedEntry) []expectedEntry {
	out := append([]expectedEntry{}, entries...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Kind < out[j].Kind
	})
	return out
}

// sortedRows orders walk rows by observed path, then kind, depth, descent and
// identity.
func sortedRows(rows []walkRow) []walkRow {
	out := append([]walkRow{}, rows...)
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if pa, pb := strings.Join(a.Path, "/"), strings.Join(b.Path, "/"); pa != pb {
			return pa < pb
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Depth != b.Depth {
			return a.Depth < b.Depth
		}
		if a.Descent != b.Descent {
			return a.Descent < b.Descent
		}
		return identityKey(a.Identity) < identityKey(b.Identity)
	})
	return out
}

// identityKey is a canonical rendering of an entry identity ("" when absent).
func identityKey(id map[string]interface{}) string {
	if id == nil {
		return ""
	}
	b, err := json.Marshal(id) // map keys marshal sorted
	if err != nil {
		panic(err)
	}
	return string(b)
}

// compareWalk compares walk entries as a multiset of (observed_path, kind,
// depth, descent, identity) (order is unspecified; duplicates are not hidden)
// and depth_pruned. An entry carries identity only when the walk requested it.
func compareWalk(g *grade, exp expectedRaw, actual evalOutcome) {
	if exp.Entries != nil {
		want := make([]walkRow, 0, len(exp.Entries))
		for _, e := range exp.Entries {
			want = append(want, walkRow{Path: e.ObservedPath, Kind: e.Kind, Depth: e.Depth, Descent: e.Descent, Identity: e.Identity})
		}
		if actual.WalkEntries == nil || !reflect.DeepEqual(sortedRows(actual.WalkEntries), sortedRows(want)) {
			g.fail("entries", "walk entries = %+v, want %+v (any order)", actual.WalkEntries, want)
		}
	}
	if exp.DepthPruned != nil && (actual.DepthPruned == nil || *actual.DepthPruned != *exp.DepthPruned) {
		g.fail("depth_pruned", "depth_pruned = %v, want %v", actual.DepthPruned, *exp.DepthPruned)
	}
}

// compareOutcome checks actual against exp. The logical model also compares
// resolved_path and the symbolic identity literally; the native grader checks
// both against the materialized tree instead.
func compareOutcome(g *grade, exp expectedRaw, actual evalOutcome, logical bool) {
	if actual.Outcome != exp.Outcome {
		g.fail("outcome", "outcome = %q (category=%q reason=%q), want %q (category=%q reason=%q)",
			actual.Outcome, actual.Category, actual.Reason, exp.Outcome, exp.Category, exp.Reason)
		return
	}
	if exp.Category != "" && actual.Category != exp.Category {
		g.fail("category", "category = %q, want %q", actual.Category, exp.Category)
	}
	if exp.Reason != "" && actual.Reason != exp.Reason {
		g.fail("reason", "reason = %q, want %q", actual.Reason, exp.Reason)
	}
	// A refused walk names its observation where the contract states one
	// (fsprims always attaches it), and never on the categories that must
	// omit it.
	if exp.ObservedPath != nil && !reflect.DeepEqual(actual.ObservedPath, exp.ObservedPath) {
		g.fail("observed_path", "observed_path = %q, want %q", actual.ObservedPath, exp.ObservedPath)
	}
	if (actual.Category == string(root.ErrBoundExceeded) || actual.Category == string(root.ErrUnsupportedCapability)) &&
		actual.ObservedPath != nil {
		g.fail("observed_path", "%s carries observed_path %q", actual.Category, actual.ObservedPath)
	}
	if logical && exp.ResolvedPath != "" && actual.ResolvedPath != exp.ResolvedPath {
		g.fail("resolved_path", "resolved_path = %q, want %q", actual.ResolvedPath, exp.ResolvedPath)
	}
	if exp.ByteLength != nil && (actual.ByteLength == nil || *actual.ByteLength != *exp.ByteLength) {
		g.fail("byte_length", "byte_length = %v, want %d", actual.ByteLength, *exp.ByteLength)
	}
	if exp.Mutation != "" && actual.Mutation != exp.Mutation {
		g.fail("mutation", "mutation = %q, want %q", actual.Mutation, exp.Mutation)
	}
	walkShape := actual.WalkEntries != nil
	for _, e := range exp.Entries {
		walkShape = walkShape || e.ObservedPath != nil
	}
	if walkShape {
		compareWalk(g, exp, actual)
	} else if exp.Entries != nil && !reflect.DeepEqual(sortedEntries(actual.Entries), sortedEntries(exp.Entries)) {
		g.fail("entries", "entries = %+v, want %+v (any order)", actual.Entries, exp.Entries)
	}
	if logical && exp.Identity != nil && !reflect.DeepEqual(actual.Identity, exp.Identity) {
		g.fail("identity", "identity = %+v, want %+v", actual.Identity, exp.Identity)
	}
	if exp.SameObject != nil && (actual.SameObject == nil || *actual.SameObject != *exp.SameObject) {
		g.fail("same_object", "same_object = %v, want %v", actual.SameObject, *exp.SameObject)
	}
	if exp.Kind != "" && actual.Kind != exp.Kind {
		g.fail("kind", "kind = %q, want %q", actual.Kind, exp.Kind)
	}
	// stat and lookup report byte_length for, and only for, a regular file.
	if exp.Outcome == "accepted" && exp.Kind != "" && exp.ByteLength == nil && actual.ByteLength != nil {
		g.fail("byte_length", "a %s result carries byte_length %d", exp.Kind, *actual.ByteLength)
	}
	if exp.Kind != "" && exp.Mtime == nil {
		g.fail("mtime", "an accepted %s expectation states no mtime", exp.Kind)
	}
	if logical && exp.Mtime != nil && !reflect.DeepEqual(actual.Mtime, exp.Mtime) {
		g.fail("mtime", "mtime = %+v, want %+v", actual.Mtime, exp.Mtime)
	}
	if logical && exp.ParentIdentity != nil && !reflect.DeepEqual(actual.ParentIdentity, exp.ParentIdentity) {
		g.fail("parent_identity", "parent_identity = %+v, want %+v", actual.ParentIdentity, exp.ParentIdentity)
	}
	if logical && exp.DirectoryIdentity != nil && !reflect.DeepEqual(actual.DirectoryIdentity, exp.DirectoryIdentity) {
		g.fail("directory_identity", "directory_identity = %+v, want %+v", actual.DirectoryIdentity, exp.DirectoryIdentity)
	}
	// An accepted result carries parent_identity or directory_identity
	// exactly when its expectation does.
	if exp.Outcome == "accepted" && (exp.ParentIdentity == nil) != (actual.ParentIdentity == nil) {
		g.fail("parent_identity", "parent_identity = %+v, expectation states %+v", actual.ParentIdentity, exp.ParentIdentity)
	}
	if exp.Outcome == "accepted" && (exp.DirectoryIdentity == nil) != (actual.DirectoryIdentity == nil) {
		g.fail("directory_identity", "directory_identity = %+v, expectation states %+v", actual.DirectoryIdentity, exp.DirectoryIdentity)
	}
	for _, m := range []struct {
		check     string
		want, got *bool
	}{
		{"matches_pre_open_identity", exp.MatchesPreOpenIdentity, actual.MatchesPreOpenIdentity},
		{"matches_pre_open_parent_identity", exp.MatchesPreOpenParentIdentity, actual.MatchesPreOpenParentIdentity},
	} {
		if m.want != nil && (m.got == nil || *m.got != *m.want) {
			got := "absent"
			if m.got != nil {
				got = strconv.FormatBool(*m.got)
			}
			g.fail(m.check, "%s = %s, want %v", m.check, got, *m.want)
		}
	}
}

func TestConformanceLogicalCorpus(t *testing.T) {
	corpus := loadCorpus(t)
	claims := loadClaims(t)
	for _, c := range corpus.Cases {
		c := c
		if _, unclaimed := claims.Operations[c.Operation]; unclaimed {
			continue
		}
		t.Run(c.ID, func(t *testing.T) {
			state := buildRecipeTree(c.Recipe)
			pre := preOpenLogical(t, c, state)
			before := cloneTree(state)
			actual := evaluateLogicalCase(c, state)
			if pre != nil {
				matchPreOpen(&actual, pre.Identity, pre.ParentIdentity)
			}
			g := &grade{id: c.ID}
			compareOutcome(g, c.Expected, actual, true)
			if !g.ok() {
				t.Fatal(g)
			}

			mutating := c.Operation == "create_exclusive" &&
				(actual.Outcome == "accepted" || actual.Category == string(root.ErrUnknownMutationOutcome))
			if !mutating || len(c.Expected.PreservesNodes) > 0 {
				if !reflect.DeepEqual(state, before) {
					t.Fatalf("%s: unexpected mutation before refusal", c.ID)
				}
			}
			for _, p := range c.Expected.PreservesNodes {
				if _, ok := state[p]; !ok {
					t.Fatalf("%s: missing preserved node %q", c.ID, p)
				}
			}
		})
	}
}

// TestLogicalFSTypeDerivedControls grades derived variants of the vendored
// cases through the logical model. Each expectation is what the vendored
// interpreter's resolve() returns for the variant. The first two mirror the
// interpreter's own derived controls (a depth-pruned identity-refused mount
// still refuses the whole walk; a walk started inside a walk-refused mount
// refuses before enumerating). The rest pin the walk's refusal order: name
// admission, then the descent refusals, then entry identity, then the
// max_entries bound, with each subdirectory descended before its later
// siblings.
func TestLogicalFSTypeDerivedControls(t *testing.T) {
	byID := map[string]corpusCase{}
	for _, c := range loadCorpus(t).Cases {
		byID[c.ID] = c
	}
	// variant copies a vendored case deeply enough to edit its limits,
	// request, runtime and recipe.
	variant := func(id, suffix string, exp expectedRaw) corpusCase {
		c, ok := byID[id]
		if !ok {
			t.Fatalf("derived control's vendored case %s is missing", id)
		}
		c.ID = id + "/" + suffix
		c.Recipe = append([]recipeNode(nil), c.Recipe...)
		if c.Runtime != nil {
			rt := *c.Runtime
			c.Runtime = &rt
		} else {
			c.Runtime = &runtimeRaw{}
		}
		c.Expected = exp
		return c
	}
	intp := func(n int) *int { return &n }
	boolp := func(b bool) *bool { return &b }
	unsupported := expectedRaw{Outcome: "refused", Category: string(root.ErrUnsupportedCapability)}
	ident := func(inode string) map[string]interface{} {
		return map[string]interface{}{"kind": "unix", "device": "10", "inode": inode}
	}
	var controls []corpusCase

	pruned := variant("walk-identity-traversed-mount-refuses-whole-walk", "max_depth=1", unsupported)
	pruned.MaxDepth = intp(1)
	controls = append(controls, pruned)

	rooted := variant("fs-type-walk-traversed-mount-refuses-whole-walk", "start-in-mount", unsupported)
	rooted.Name = "a/mnt"
	controls = append(controls, rooted)

	// Walk entry identity unsupported refuses even when every node has one
	// (the vendored case's nodes have none, which refuses on its own).
	identUnsupported := variant("walk-identity-unsupported-refuses-whole-walk", "all-nodes-have-identity", unsupported)
	for i := range identUnsupported.Recipe {
		identUnsupported.Recipe[i].Identity = ident(fmt.Sprint(100 + i))
	}
	controls = append(controls, identUnsupported)

	// (a) A walk-refused mount is refused at its observation, before the bound.
	for _, n := range []int{0, 1} {
		c := variant("fs-type-walk-traversed-mount-refuses-whole-walk", fmt.Sprintf("max_entries=%d", n), unsupported)
		c.MaxEntries = intp(n)
		controls = append(controls, c)
	}

	// (b) Two files fill the bound, then a walk-refused mount is observed:
	// the mount's refusal wins over bound_exceeded.
	b := variant("fs-type-walk-traversed-mount-refuses-whole-walk", "files-then-refused-mount", unsupported)
	b.MaxEntries = intp(2)
	b.Recipe = []recipeNode{
		{Path: "a", Kind: "directory"},
		{Path: "a/a1", Kind: "regular_file", ByteLength: uint64p(1)},
		{Path: "a/a2", Kind: "regular_file", ByteLength: uint64p(1)},
		{Path: "a/mnt", Kind: "mount_boundary"},
	}
	controls = append(controls, b)

	// (c) The second entry has no identity: its identity refusal wins over
	// bound_exceeded.
	cIdent := variant("walk-identity-opt-in-nested", "second-entry-without-identity", unsupported)
	cIdent.MaxEntries, cIdent.MaxDepth = intp(1), intp(2)
	cIdent.Recipe = []recipeNode{
		{Path: "a", Kind: "directory"},
		{Path: "a/f1", Kind: "regular_file", ByteLength: uint64p(1), Identity: ident("1")},
		{Path: "a/f2", Kind: "regular_file", ByteLength: uint64p(1)},
	}
	controls = append(controls, cIdent)

	// (d) Descent admission wins over bound_exceeded.
	d := variant("walk-refuses-reserved-dir-descent", "max_entries=0",
		expectedRaw{Outcome: "refused", Category: string(root.ErrInvalidName), ObservedPath: []string{"a", "CON"}})
	d.MaxEntries = intp(0)
	controls = append(controls, d)

	// (e) no_xdev's cross_device refusal of the mount wins over the mount's
	// identity refusal.
	e := variant("walk-identity-traversed-mount-refuses-whole-walk", "no_xdev",
		expectedRaw{Outcome: "refused", Category: string(root.ErrPolicyDenied), Reason: string(root.ReasonCrossDevice), ObservedPath: []string{"a", "mnt"}})
	e.Request = &requestCapsRaw{NoXdev: true}
	e.Runtime.NoXdevAvailable = boolp(true)
	controls = append(controls, e)

	// (f) An identity walk of an empty start whose filesystem refuses stat
	// is refused before enumerating.
	f := variant("walk-identity-opt-in-nested", "empty-start-stat-refused", unsupported)
	f.MaxEntries, f.MaxDepth = intp(4), intp(2)
	f.Recipe = []recipeNode{{Path: "a", Kind: "directory"}}
	f.Runtime.RootFSRefusedOps = []string{"stat"}
	controls = append(controls, f)

	// (g) A replaced directory keeps the replacement's refusal under
	// include_identity, though the directory has no identity.
	g := variant("walk-dir-replaced-by-link", "include_identity",
		expectedRaw{Outcome: "refused", Category: string(root.ErrPolicyDenied), Reason: string(root.ReasonLinkRefused), ObservedPath: []string{"a", "sub"}})
	g.IncludeIdentity = true
	g.Runtime.WalkEntryIdentitySupported = true
	controls = append(controls, g)

	// (h) The root filesystem's refusal of a path operation is checked before
	// resolution, so it wins over not_found.
	h := variant("fs-type-root-unrecognized-refuses-open-read", "missing-leaf", unsupported)
	h.Name = "a/missing.txt"
	controls = append(controls, h)

	// (i) The walk is depth-first across levels: a/b is descended, and its
	// walk-refused mount observed, before the later siblings a/c and a/d
	// would exceed the bound. A walk that lists a whole directory before
	// descending its subdirectories returns bound_exceeded instead.
	i := variant("fs-type-walk-traversed-mount-refuses-whole-walk", "depth-first-before-siblings", unsupported)
	i.MaxEntries, i.MaxDepth = intp(2), intp(4)
	i.Runtime.MountFSRefusedOps = []mountFSRefusedRaw{{Path: "a/b/mnt", RefusedOps: []string{"walk"}}}
	i.Recipe = []recipeNode{
		{Path: "a", Kind: "directory"},
		{Path: "a/b", Kind: "directory"},
		{Path: "a/b/mnt", Kind: "mount_boundary"},
		{Path: "a/c", Kind: "regular_file", ByteLength: uint64p(1)},
		{Path: "a/d", Kind: "regular_file", ByteLength: uint64p(1)},
	}
	controls = append(controls, i)

	ran := 0
	for _, c := range controls {
		c := c
		t.Run(c.ID, func(t *testing.T) {
			g := &grade{id: c.ID}
			compareOutcome(g, c.Expected, evaluateLogicalCase(c, buildRecipeTree(c.Recipe)), true)
			if !g.ok() {
				t.Fatal(g)
			}
			ran++
		})
	}
	if want := 13; ran != want && !subtestsFiltered() {
		t.Fatalf("ran %d derived controls, want %d", ran, want)
	}
}

func uint64p(n uint64) *uint64 { return &n }

// Reasons a job is not executed natively. These are the only native skips.
const (
	skipUnmappedRef          = "open_root takes a path; resolving a root_ref binding is the caller's, so an unmapped reference has no native form"
	skipFIFOWindows          = "Windows has no FIFOs"
	skipHeldDescendantRename = "Windows refuses to rename a directory while a file under it is open, whatever the share mode, so a pre_open handle cannot be held across a rename of its ancestor; the runner confirms the host refuses that rename"
	skipNULLinkTarget        = "a symbolic link target cannot contain NUL"
	skipWalkReplace          = "replacing a directory between its observation and its descent needs a hook inside walk; the unit test TestWalkDescentIntoReplacedDirectoryIsRefused covers it"
	skipFSType               = "a filesystem-type refusal needs a filesystem of that type; the fsprims-root fstype_policy tests and the filesystem-type fault-seam unit tests cover it natively"
	skipWalkIdentity         = "the API offers no walk entry identity, so no native request can ask for it"
	skipIDUnavailable        = "an identity-capable local directory always exposes its handle identity, so the missing observation is a logical-evaluator control; TestIdentityUnavailableIsNotAMismatch covers it natively through the filesystem-type seam"
	skipMetadataModel        = "the case models an adapter that does not offer read_dir entry metadata; the Go tree offers it on the graded cells"
)

// heldDescendantRename is the first runtime.mutations rename whose source is
// a proper ancestor directory of the case's pre_open object, or nil.
func heldDescendantRename(c corpusCase) *mutationRaw {
	if c.Runtime == nil || c.Runtime.PreOpen == nil {
		return nil
	}
	for i := range c.Runtime.Mutations {
		m := &c.Runtime.Mutations[i]
		if m.Op == "rename" && strings.HasPrefix(c.Runtime.PreOpen.Name, m.From+"/") {
			return m
		}
	}
	return nil
}

// hostRefusesHeldDescendantRename attempts c's ancestor rename while holding
// its pre_open handle (filesystem-access.md: the runner runs the case
// natively if the rename succeeds). Only an access-denied refusal counts; any
// other failure is a runner fault.
func hostRefusesHeldDescendantRename(t *testing.T, c corpusCase) bool {
	t.Helper()
	m := heldDescendantRename(c)
	rootDir := materializeRecipe(t, c, t.TempDir())
	r, err := root.OpenRoot(rootDir)
	if err != nil {
		t.Fatalf("%s: OpenRoot: %v", c.ID, err)
	}
	defer r.Close()
	held, _, oerr := r.OpenRegular(root.Profile(c.Runtime.PreOpen.Profile), c.Runtime.PreOpen.Name)
	if oerr != nil {
		t.Fatalf("%s: pre_open: %v", c.ID, oerr)
	}
	defer held.Close()
	rerr := os.Rename(filepath.Join(rootDir, filepath.FromSlash(m.From)), filepath.Join(rootDir, filepath.FromSlash(m.To)))
	if rerr == nil {
		return false
	}
	if !errors.Is(rerr, os.ErrPermission) {
		t.Fatalf("%s: ancestor rename failed for another reason: %v", c.ID, rerr)
	}
	return true
}

// nativeSkipReason is why c cannot be executed natively on this host, or "".
// A mount_boundary materializes as a plain directory and every no_xdev request
// is refused before resolution, so no_xdev and mount-boundary recipes run. A
// post-create fault is injected through the engine's test seam.
func nativeSkipReason(c corpusCase) string {
	if c.Runtime != nil && (len(c.Runtime.RootFSRefusedOps) > 0 || len(c.Runtime.MountFSRefusedOps) > 0) {
		return skipFSType
	}
	if c.Operation == string(root.OpWalk) && c.IncludeIdentity {
		return skipWalkIdentity
	}
	if c.Runtime != nil && len(c.Runtime.ReplaceOnDescent) > 0 {
		return skipWalkReplace
	}
	if c.Operation == "open_root" {
		b, ok := rootBinding(c)
		if !ok {
			return skipUnmappedRef
		}
		if c.AccessRequest.ExpectedIdentity != nil && b.Identity == nil {
			if _, exists := buildRecipeTree(c.Recipe)[b.Path]; exists {
				return skipIDUnavailable
			}
		}
	}
	if c.Operation == string(root.OpReadDir) {
		if c.Metadata && (c.Runtime == nil || !c.Runtime.ReadDirEntryMetadataSupported) {
			return skipMetadataModel
		}
		if n, exists := buildRecipeTree(c.Recipe)[c.Name]; c.ExpectedDirectoryIdentity != nil && exists && n.Identity == nil {
			return skipIDUnavailable
		}
	}
	if runtime.GOOS == "windows" && heldDescendantRename(c) != nil {
		return skipHeldDescendantRename
	}
	for _, n := range c.Recipe {
		if n.Kind == "fifo" && runtime.GOOS == "windows" {
			return skipFIFOWindows
		}
		if n.Kind == "symlink" && strings.IndexByte(n.Target, 0) >= 0 {
			return skipNULLinkTarget
		}
	}
	return ""
}

func rootBinding(c corpusCase) (rootBindingRaw, bool) {
	if c.AccessRequest == nil || c.Runtime == nil {
		return rootBindingRaw{}, false
	}
	for _, b := range c.Runtime.RootBindings {
		if b.Ref == c.AccessRequest.RootRef {
			return b, true
		}
	}
	return rootBindingRaw{}, false
}

// Expected native skip sets per OS, keyed by "<grade>/<case id>", for the
// claimed vendored jobs. Every other job executes natively.
var claimSkipsUnix = map[string]string{
	"as_vendored/malformed-link-target":     skipNULLinkTarget,
	"as_vendored/root-unmapped-reference":   skipUnmappedRef,
	"as_vendored/root-unmapped-no-xdev":     skipUnmappedRef,
	"as_vendored/root-unmapped-concurrent":  skipUnmappedRef,
	"as_vendored/walk-dir-replaced-by-link": skipWalkReplace,

	"as_vendored/fs-type-root-unrecognized-refuses-open-read":      skipFSType,
	"as_vendored/fs-type-identity-refused-stat":                    skipFSType,
	"as_vendored/fs-type-create-refused-preserves-tree":            skipFSType,
	"as_vendored/fs-type-walk-traversed-mount-refuses-whole-walk":  skipFSType,
	"as_vendored/fs-type-plain-walk-across-identity-refused-mount": skipFSType,
	"as_vendored/fs-type-expected-identity-open-root-refused":      skipFSType,
	"as_vendored/fs-type-create-in-refused-mount-preserves-tree":   skipFSType,
	"as_vendored/walk-identity-traversed-mount-refuses-whole-walk": skipFSType,
	"as_vendored/walk-identity-unsupported-refuses-whole-walk":     skipWalkIdentity,
	"refused/walk-identity-opt-in-nested":                          skipWalkIdentity,
	"refused/walk-identity-cross-mount-reports-mounted-root":       skipWalkIdentity,

	"as_vendored/open-regular-fs-type-stat-refused":                   skipFSType,
	"as_vendored/read-dir-metadata-mount-stat-refused":                skipFSType,
	"as_vendored/open-regular-stat-refused-precedes-leaf-probe":       skipFSType,
	"as_vendored/open-regular-submount-overrides-root-refusal":        skipFSType,
	"as_vendored/walk-identity-unsupported-on-identity-complete-tree": skipWalkIdentity,
	"refused/walk-identity-supported-on-identity-complete-tree":       skipWalkIdentity,
	"as_vendored/walk-identity-unsupported-precedes-missing-start":    skipWalkIdentity,
	"refused/walk-identity-pruned-mount-no-xdev-refused":              skipWalkIdentity,
	"as_vendored/root-expected-identity-observation-unavailable":      skipIDUnavailable,
	"as_vendored/read-dir-expected-identity-observation-unavailable":  skipIDUnavailable,
	"as_vendored/read-dir-metadata-unsupported-refuses-whole-listing": skipMetadataModel,
}

var expectedClaimSkips = map[string]map[string]string{
	"darwin": claimSkipsUnix,
	"linux":  claimSkipsUnix,
	"windows": withSkips(claimSkipsUnix, map[string]string{
		"as_vendored/lookup-parent-swap-hardlink-detected":          skipHeldDescendantRename,
		"as_vendored/lookup-parent-renamed-old-name-not-found":      skipHeldDescendantRename,
		"as_vendored/lookup-parent-renamed-new-name-reports-parent": skipHeldDescendantRename,
		"as_vendored/fifo-root":                                     skipFIFOWindows,
		"as_vendored/fifo-leaf-containment":                         skipFIFOWindows,
		"as_vendored/fifo-component":                                skipFIFOWindows,
		"as_vendored/read-dir-observes-fifo":                        skipFIFOWindows,
		"as_vendored/walk-observes-fifo":                            skipFIFOWindows,
		"as_vendored/open-handle-fifo-refused":                      skipFIFOWindows,
		"as_vendored/lookup-final-fifo-observed-as-other":           skipFIFOWindows,
	}),
}

// withSkips is base with extra added, in a new map.
func withSkips(base, extra map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(extra))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

// subtestsFiltered reports whether -run or -skip can filter subtests, in which
// case the executed set is not asserted.
func subtestsFiltered() bool {
	run := flag.Lookup("test.run")
	skip := flag.Lookup("test.skip")
	return (run != nil && strings.Contains(run.Value.String(), "/")) ||
		(skip != nil && skip.Value.String() != "")
}

// assertExecutedSet checks that the jobs skipped on this host are exactly
// want[GOOS] (with the same reasons) and that every other job ran.
func assertExecutedSet(t *testing.T, jobs []string, skipped map[string]string, ran map[string]bool, want map[string]map[string]string) {
	t.Helper()
	expected, ok := want[runtime.GOOS]
	if !ok {
		t.Fatalf("no expected native skip set for GOOS=%s", runtime.GOOS)
	}
	if !reflect.DeepEqual(skipped, expected) {
		t.Errorf("native skips on %s = %v, want %v", runtime.GOOS, skipped, expected)
	}
	if subtestsFiltered() {
		t.Log("subtests filtered by -run/-skip; executed set not asserted")
		return
	}
	for _, key := range jobs {
		_, skip := expected[key]
		if ran[key] == skip {
			t.Errorf("%s: executed=%v, want %v", key, ran[key], !skip)
		}
	}
	t.Logf("%d jobs: %d executed natively, %d skipped", len(jobs), len(ran), len(skipped))
}

// fixtureContents is what a regular-file recipe node materializes to: its
// stated byte_length of 'x', or else a non-empty text unique to its path. No
// expectation depends on the length of a file whose recipe omits byte_length
// (TestFixtureContentsLeaveExpectationsIntact), so distinct contents let the
// grader tell objects apart and make truncation or overwrite visible.
func fixtureContents(n recipeNode) []byte {
	if n.ByteLength != nil {
		return bytes.Repeat([]byte("x"), int(*n.ByteLength))
	}
	return []byte("fsprims fixture " + n.Path + "\n")
}

// TestFixtureContentsLeaveExpectationsIntact checks that every case whose
// expectation or request depends on a file length states byte_length for
// every regular file in its recipe.
func TestFixtureContentsLeaveExpectationsIntact(t *testing.T) {
	cases := loadCorpus(t).Cases
	var vectors vectorsFile
	loadConformanceJSON(t, "vectors.json", &vectors)
	for _, c := range append(cases, vectors.Cases...) {
		if c.MaxBytes == nil && c.Expected.ByteLength == nil {
			continue
		}
		for _, n := range c.Recipe {
			if n.Kind == "regular_file" && n.ByteLength == nil {
				t.Errorf("%s: %s omits byte_length but the case depends on file length", c.ID, n.Path)
			}
		}
	}
}

func materializeNode(t *testing.T, baseDir string, n recipeNode) {
	t.Helper()
	full := filepath.Join(baseDir, filepath.FromSlash(n.Path))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir parent for %s: %v", n.Path, err)
	}
	switch n.Kind {
	case "directory", "mount_boundary":
		if err := os.MkdirAll(full, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", n.Path, err)
		}
	case "regular_file":
		if err := os.WriteFile(full, fixtureContents(n), 0o644); err != nil {
			t.Fatalf("write %s: %v", n.Path, err)
		}
	case "symlink":
		if err := os.Symlink(n.Target, full); err != nil {
			t.Fatalf("symlink %s -> %s: %v", n.Path, n.Target, err)
		}
	case "fifo":
		ok, err := makeTestFIFO(full)
		if !ok {
			t.Skip("FIFO unavailable on this platform")
		}
		if err != nil {
			t.Fatalf("mkfifo %s: %v", n.Path, err)
		}
	default:
		t.Fatalf("unknown recipe node kind %q", n.Kind)
	}
}

// materializeRecipe builds c's recipe with the root at work/root and
// outside-root nodes under work.
func materializeRecipe(t *testing.T, c corpusCase, work string) string {
	t.Helper()
	rootDir := filepath.Join(work, "root")
	if err := os.MkdirAll(rootDir, 0o755); err != nil {
		t.Fatalf("mkdir rootDir: %v", err)
	}
	tree := buildRecipeTree(c.Recipe)
	baseOf := func(n recipeNode) string {
		if tree[n.Path].OutsideRoot {
			return work
		}
		return rootDir
	}
	materializeAll(t, c.Recipe, baseOf)
	// Stated mtimes are set once every node exists, so no later creation
	// changes a directory's.
	for _, n := range c.Recipe {
		if n.Mtime != nil {
			setRecipeMtime(t, filepath.Join(baseOf(n), filepath.FromSlash(n.Path)), n.Mtime)
		}
	}
	return rootDir
}

// materializeAll makes the recipe nodes, links last. On Windows os.Symlink
// types a link by its target when it is made, so a link is made once its
// target exists where it can (a chain of links to a directory is then all
// directory links); links whose targets never appear are made last.
func materializeAll(t *testing.T, nodes []recipeNode, baseOf func(recipeNode) string) {
	t.Helper()
	var pending []recipeNode
	for _, n := range nodes {
		if n.Kind == "symlink" {
			pending = append(pending, n)
		} else {
			materializeNode(t, baseOf(n), n)
		}
	}
	targetExists := func(n recipeNode) bool {
		full := filepath.Join(baseOf(n), filepath.FromSlash(n.Path))
		target := filepath.FromSlash(n.Target)
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(full), target)
		}
		_, err := os.Stat(target)
		return err == nil
	}
	for len(pending) > 0 {
		var batch, rest []recipeNode
		for _, n := range pending {
			if runtime.GOOS != "windows" || targetExists(n) {
				batch = append(batch, n)
			} else {
				rest = append(rest, n)
			}
		}
		if len(batch) == 0 {
			batch, rest = rest, nil
		}
		for _, n := range batch {
			materializeNode(t, baseOf(n), n)
		}
		pending = rest
	}
}

type snapshotNode struct {
	Kind    string
	Size    int64
	Content string // regular files
	Target  string // symbolic links
}

// snapshotTree records every node under dir, without following links:
// relative path -> (kind, size, content, link target). It covers the root and
// the outside-root nodes alike.
func snapshotTree(t *testing.T, dir string) map[string]snapshotNode {
	t.Helper()
	out := make(map[string]snapshotNode)
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == dir {
			return nil
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		node := snapshotNode{Kind: "other"}
		switch mode := fi.Mode(); {
		case mode&os.ModeSymlink != 0:
			node.Kind = "symlink"
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			node.Target = target
		case mode.IsDir():
			node.Kind = "directory"
		case mode.IsRegular():
			node.Kind = "regular_file"
			node.Size = fi.Size()
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			node.Content = string(data)
		}
		out[filepath.ToSlash(rel)] = node
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot materialized tree: %v", err)
	}
	return out
}

// compareSnapshots fails the snapshot check unless after is before plus
// exactly the nodes in added.
func compareSnapshots(g *grade, before, after, added map[string]snapshotNode) {
	want := make(map[string]snapshotNode, len(before)+len(added))
	for k, v := range before {
		want[k] = v
	}
	for k, v := range added {
		if _, exists := before[k]; exists {
			g.fail("snapshot", "%s existed before the operation", k)
		}
		want[k] = v
	}
	if reflect.DeepEqual(after, want) {
		return
	}
	keys := make(map[string]bool)
	for k := range want {
		keys[k] = true
	}
	for k := range after {
		keys[k] = true
	}
	var diffs []string
	for k := range keys {
		w, inWant := want[k]
		a, inAfter := after[k]
		switch {
		case !inAfter:
			diffs = append(diffs, fmt.Sprintf("missing %s (want %+v)", k, w))
		case !inWant:
			diffs = append(diffs, fmt.Sprintf("unexpected %s = %+v", k, a))
		case w != a:
			diffs = append(diffs, fmt.Sprintf("changed %s: %+v, want %+v", k, a, w))
		}
	}
	sort.Strings(diffs)
	g.fail("snapshot", "materialized tree changed: %s", strings.Join(diffs, "; "))
}

// heldObject is what an adapter returns for an accepted open_read or
// create_exclusive. *root.HeldFile implements it.
type heldObject interface {
	File() *os.File
	Identity() (root.ObjectId, *root.Error)
	Close() error
}

// pathAdapter performs the four path operations. The grader drives fsprims
// and the negative controls' broken adapters through this one interface.
type pathAdapter interface {
	OpenRead(prof root.Profile, name string, opts root.ReadOptions) ([]byte, heldObject, *root.Error)
	CreateExclusive(prof root.Profile, name string, opts root.CreateOptions) (heldObject, *root.Error)
	ReadDir(prof root.Profile, name string, opts root.ReadDirOptions) (root.DirListing, *root.Error)
	Walk(prof root.Profile, name string, opts root.WalkOptions) (walkResult, *root.Error)
	OpenRegular(prof root.Profile, name string, opts root.OpenRegularOptions) (*root.HeldFile, root.Stat, *root.Error)
	Lookup(prof root.Profile, name string, opts root.LookupOptions) (root.LookupResult, *root.Error)
}

// walkResult is an accepted walk as graded: the resolved start path, the
// entries and depth_pruned. Extra holds any other field the native walk
// result carried and Missing any graded field it did not serialize; both
// must stay empty.
type walkResult struct {
	ResolvedPath []string
	Rows         []walkRow
	DepthPruned  bool
	Extra        map[string]interface{}
	Missing      []string
}

// adapterFactory builds an adapter over the held root r at host path rootDir.
type adapterFactory func(r *root.Root, rootDir string) pathAdapter

// fsprimsAdapter is root.Root. A nil enabled grades the exported API (which
// enforces root.SupportedProfiles); a non-nil enabled drives the unexported
// implementations with that profile set.
type fsprimsAdapter struct {
	r       *root.Root
	enabled []root.Profile
}

func fsprims(enabled []root.Profile) adapterFactory {
	return func(r *root.Root, _ string) pathAdapter { return fsprimsAdapter{r: r, enabled: enabled} }
}

func (a fsprimsAdapter) OpenRead(prof root.Profile, name string, opts root.ReadOptions) ([]byte, heldObject, *root.Error) {
	var (
		data []byte
		hf   *root.HeldFile
		err  *root.Error
	)
	if a.enabled == nil {
		data, hf, err = a.r.OpenReadWith(prof, name, opts)
	} else {
		data, hf, err = root.OpenReadWithEnabled(a.r, prof, name, opts, a.enabled)
	}
	if err != nil {
		return nil, nil, err
	}
	return data, hf, nil
}

func (a fsprimsAdapter) CreateExclusive(prof root.Profile, name string, opts root.CreateOptions) (heldObject, *root.Error) {
	var (
		hf  *root.HeldFile
		err *root.Error
	)
	if a.enabled == nil {
		hf, err = a.r.CreateExclusiveWith(prof, name, opts)
	} else {
		hf, err = root.CreateExclusiveWithEnabled(a.r, prof, name, opts, a.enabled)
	}
	if err != nil {
		return nil, err
	}
	return hf, nil
}

func (a fsprimsAdapter) ReadDir(prof root.Profile, name string, opts root.ReadDirOptions) (root.DirListing, *root.Error) {
	if a.enabled == nil {
		return a.r.ReadDirListing(prof, name, opts)
	}
	return root.ReadDirWithEnabled(a.r, prof, name, opts, a.enabled)
}

func (a fsprimsAdapter) OpenRegular(prof root.Profile, name string, opts root.OpenRegularOptions) (*root.HeldFile, root.Stat, *root.Error) {
	if a.enabled == nil {
		return a.r.OpenRegularWith(prof, name, opts)
	}
	return root.OpenRegularWithEnabled(a.r, prof, name, opts, a.enabled)
}

func (a fsprimsAdapter) Lookup(prof root.Profile, name string, opts root.LookupOptions) (root.LookupResult, *root.Error) {
	if a.enabled == nil {
		return a.r.LookupWith(prof, name, opts)
	}
	return root.LookupWithEnabled(a.r, prof, name, opts, a.enabled)
}

func (a fsprimsAdapter) Walk(prof root.Profile, name string, opts root.WalkOptions) (walkResult, *root.Error) {
	var (
		w   root.Walk
		err *root.Error
	)
	if a.enabled == nil {
		w, err = a.r.WalkWith(prof, name, opts)
	} else {
		w, err = root.WalkWithEnabled(a.r, prof, name, opts, a.enabled)
	}
	if err != nil {
		return walkResult{}, err
	}
	return walkResultOf(w), nil
}

// walkShape is root.Walk as graded. The conversion in walkResultOf stops
// compiling if Walk gains, loses or changes a field.
type walkShape struct {
	ResolvedPath []string
	Entries      []root.WalkEntry
	DepthPruned  bool
}

// walkResultOf projects a native walk without dropping anything: any field
// beyond the graded three, as the walk serializes, is carried into Extra and
// any graded field it does not serialize into Missing, for the grader to
// refuse.
func walkResultOf(w root.Walk) walkResult {
	s := walkShape(w)
	out := walkResult{ResolvedPath: s.ResolvedPath, Rows: make([]walkRow, 0, len(s.Entries)), DepthPruned: s.DepthPruned}
	for _, e := range s.Entries {
		out.Rows = append(out.Rows, walkRowOf(e))
	}
	raw, err := json.Marshal(w)
	if err != nil {
		panic(err)
	}
	var fields map[string]interface{}
	if err := json.Unmarshal(raw, &fields); err != nil {
		panic(err)
	}
	extra := func(k string, v interface{}) {
		if out.Extra == nil {
			out.Extra = map[string]interface{}{}
		}
		out.Extra[k] = v
	}
	for _, k := range []string{"resolved_path", "entries", "depth_pruned"} {
		if _, ok := fields[k]; !ok {
			out.Missing = append(out.Missing, k)
		}
	}
	for k, v := range fields {
		switch k {
		case "resolved_path", "entries", "depth_pruned":
		default:
			extra(k, v)
		}
	}
	// The serialized graded fields agree with the projection; a field that
	// serializes differently is reported as unexpected.
	if v, ok := fields["depth_pruned"]; ok && v != s.DepthPruned {
		extra("depth_pruned", v)
	}
	if v, ok := fields["resolved_path"]; ok {
		var got []string
		if b, err := json.Marshal(v); err != nil || json.Unmarshal(b, &got) != nil || len(got) != len(s.ResolvedPath) || (len(got) > 0 && !reflect.DeepEqual(got, s.ResolvedPath)) {
			extra("resolved_path", v)
		}
	}
	if v, ok := fields["entries"]; ok {
		if list, isList := v.([]interface{}); !isList || len(list) != len(s.Entries) {
			extra("entries", v)
		}
	}
	return out
}

// walkEntryShape is root.WalkEntry as graded. The conversion in walkRowOf
// stops compiling if WalkEntry gains, loses or changes a field.
type walkEntryShape struct {
	ObservedPath []string
	Kind         root.FileKind
	Depth        int
	Descent      root.WalkDescent
}

// walkRowOf projects a native walk entry without dropping anything: identity
// and any field beyond the graded four, as the entry serializes, are carried
// into the row for the grader to refuse.
func walkRowOf(e root.WalkEntry) walkRow {
	s := walkEntryShape(e)
	row := walkRow{Path: s.ObservedPath, Kind: string(s.Kind), Depth: s.Depth, Descent: string(s.Descent)}
	raw, err := json.Marshal(e)
	if err != nil {
		panic(err)
	}
	var fields map[string]interface{}
	if err := json.Unmarshal(raw, &fields); err != nil {
		panic(err)
	}
	for k, v := range fields {
		switch k {
		case "observed_path", "kind", "depth", "descent":
		case "identity":
			id, ok := v.(map[string]interface{})
			if !ok {
				id = map[string]interface{}{"value": v}
			}
			row.Identity = id
		default:
			if row.Extra == nil {
				row.Extra = map[string]interface{}{}
			}
			row.Extra[k] = v
		}
	}
	return row
}

// hostWalk is an independent no-follow walk of the materialized tree from
// start, using os.ReadDir and os.Lstat only: what a faithful walk must report
// there.
func hostWalk(rootDir string, start []string, maxDepth int) ([]walkRow, error) {
	rows := []walkRow{}
	type dirAt struct {
		path  []string
		depth int
	}
	work := []dirAt{{start, 0}}
	for len(work) > 0 {
		d := work[len(work)-1]
		work = work[:len(work)-1]
		host := filepath.Join(append([]string{rootDir}, d.path...)...)
		listing, err := os.ReadDir(host)
		if err != nil {
			return nil, err
		}
		for _, de := range listing {
			fi, err := os.Lstat(filepath.Join(host, de.Name()))
			if err != nil {
				return nil, err
			}
			p := append(append([]string{}, d.path...), de.Name())
			kind := entryKind(fi.Mode())
			depth := d.depth + 1
			descent := "not_applicable"
			if kind == "directory" {
				if depth < maxDepth {
					work = append(work, dirAt{p, depth})
					descent = "descended"
				} else {
					descent = "not_descended_depth_limit"
				}
			}
			rows = append(rows, walkRow{Path: p, Kind: kind, Depth: depth, Descent: descent})
		}
	}
	return rows, nil
}

func objectIDMap(id root.ObjectId) map[string]interface{} {
	raw, err := json.Marshal(id)
	if err != nil {
		panic(err)
	}
	var out map[string]interface{}
	if err := json.Unmarshal(raw, &out); err != nil {
		panic(err)
	}
	return out
}

// checkIdentityAt compares id with an independent no-follow observation of
// hostPath (Unix lstat device and inode; Windows FileIdInfo of an
// attribute-only reparse-point open); see independentIdentity.
func checkIdentityAt(g *grade, check, hostPath string, id root.ObjectId) {
	want, ok, err := independentIdentity(hostPath)
	if !ok {
		return
	}
	if err != nil {
		g.fail(check, "independent lstat of %s: %v", hostPath, err)
		return
	}
	if id != want {
		g.fail(check, "identity %+v is not the identity %+v of %s", id, want, hostPath)
	}
}

// checkHeldIdentityAt checks the held handle's identity against hostPath; an
// identity refused on this host's filesystem type fails the check.
func checkHeldIdentityAt(g *grade, check, hostPath string, held heldObject) {
	id, err := held.Identity()
	if err != nil {
		g.fail(check, "identity of the returned handle: %v", err)
		return
	}
	checkIdentityAt(g, check, hostPath, id)
}

// checkSameFileAt checks that held is the object at hostPath (os.SameFile on
// the held file's fstat and an lstat of the path).
func checkSameFileAt(g *grade, check, hostPath string, held heldObject) {
	fi, err := os.Lstat(hostPath)
	if err != nil {
		g.fail(check, "independent lstat of %s: %v", hostPath, err)
		return
	}
	hfi, err := held.File().Stat()
	if err != nil {
		g.fail(check, "fstat on the returned handle: %v", err)
		return
	}
	if !os.SameFile(fi, hfi) {
		g.fail(check, "the returned handle is not the object at %s", hostPath)
	}
}

func entryKind(mode os.FileMode) string {
	switch {
	case mode&os.ModeSymlink != 0:
		return "symlink"
	case mode.IsDir():
		return "directory"
	case mode.IsRegular():
		return "regular_file"
	default:
		return "other"
	}
}

// expectedHostPath is the host path of exp's resolved_path under rootDir when
// exp is accepted; ok is false for a refusal.
func expectedHostPath(g *grade, rootDir string, exp expectedRaw) (string, bool) {
	if exp.Outcome != "accepted" {
		return "", false
	}
	if exp.ResolvedPath == "" {
		g.fail("resolved_path", "accepted expectation states no resolved_path")
		return "", false
	}
	return filepath.Join(rootDir, filepath.FromSlash(exp.ResolvedPath)), true
}

// gradeNative materializes c in a fresh directory, runs it natively and
// grades the outcome, the object reached and the tree. Path operations go
// through the adapter mk builds.
func gradeNative(t *testing.T, c corpusCase, mk adapterFactory) *grade {
	t.Helper()
	g := &grade{id: c.ID}
	work := t.TempDir()
	switch c.Operation {
	case "open_root":
		gradeOpenRoot(t, g, c, work)
	case "stat", "same_object":
		gradeHeldHandle(t, g, c, work)
	default:
		gradePathOp(t, g, nativeExpectation(c), work, mk)
	}
	return g
}

// nativeExpectation is the case with the expectation this host must meet
// natively. On Windows every reparse point met under no-links/v0 is refused
// as reparse_refused (filesystem-access.md, no-links/v0); the portable recipe
// states link_refused.
func nativeExpectation(c corpusCase) corpusCase {
	if runtime.GOOS == "windows" && root.Profile(c.Profile) == root.ProfileNoLinks &&
		c.Expected.Reason == string(root.ReasonLinkRefused) {
		c.Expected.Reason = string(root.ReasonReparseRefused)
	}
	return c
}

func gradeOpenRoot(t *testing.T, g *grade, c corpusCase, work string) {
	t.Helper()
	ws := filepath.Join(work, "workspace")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatalf("mkdir workspace: %v", err)
	}
	materializeAll(t, c.Recipe, func(recipeNode) string { return ws })
	binding, ok := rootBinding(c)
	if !ok {
		t.Fatalf("%s: unmapped root_ref reached the native grader", c.ID)
	}
	targetFull := filepath.Join(ws, filepath.FromSlash(binding.Path))
	reqCaps := root.RequestCapabilities{
		NoXdev:    c.AccessRequest.Capabilities.NoXdev,
		Adversary: root.AdversaryLevel(c.AccessRequest.Capabilities.Adversary),
	}
	// The recipe's symbolic identities say whether expected_identity matches
	// the bound object; the request carries the materialized identity or a
	// mismatching one accordingly.
	var expID *root.ObjectId
	if c.AccessRequest.ExpectedIdentity != nil {
		probe, probeErr := root.OpenRoot(targetFull)
		if probeErr == nil {
			actualID, idErr := probe.Identity()
			_ = probe.Close()
			if idErr != nil {
				t.Fatalf("%s: identity of the bound root: %v", c.ID, idErr)
			}
			if reflect.DeepEqual(binding.Identity, c.AccessRequest.ExpectedIdentity) {
				expID = &actualID
			} else {
				mismatch := actualID
				mismatch.Inode += "999"
				mismatch.FileID128 += "999"
				expID = &mismatch
			}
		}
	}
	before := snapshotTree(t, work)
	var actual evalOutcome
	r, err := root.OpenRootWith(targetFull, root.RootOptions{Capabilities: reqCaps, ExpectedIdentity: expID})
	if err != nil {
		actual = outcomeFromError(err)
	} else {
		actual = evalOutcome{Outcome: "accepted", ResolvedPath: binding.Path}
		if c.Expected.Outcome == "accepted" {
			if p, ok := expectedHostPath(g, ws, c.Expected); ok {
				if id, idErr := r.Identity(); idErr != nil {
					g.fail("resolved_path", "identity of the opened root: %v", idErr)
				} else {
					checkIdentityAt(g, "resolved_path", p, id)
				}
			}
		}
		_ = r.Close()
	}
	compareSnapshots(g, before, snapshotTree(t, work), nil)
	compareOutcome(g, c.Expected, actual, false)
}

type boundHandle struct {
	hf *root.HeldFile
	// dir is the held directory bound to a handle whose metadata kind is
	// directory (stat only).
	dir       *root.Root
	recipeGen int
	live      bool
	hostPath  string
	object    map[string]interface{}
}

// heldStatter is a held handle stat can inspect: a *root.HeldFile or a
// *root.Root.
type heldStatter interface {
	StatWith(generation uint64, caps root.RequestCapabilities) (root.Stat, *root.Error)
	LifetimeGeneration() uint64
	Identity() (root.ObjectId, *root.Error)
}

func (b boundHandle) statter() heldStatter {
	if b.dir != nil {
		return b.dir
	}
	return b.hf
}

func gradeHeldHandle(t *testing.T, g *grade, c corpusCase, work string) {
	t.Helper()
	rootDir := materializeRecipe(t, c, work)
	altPath := filepath.Join(rootDir, "__alt_object__")
	if err := os.WriteFile(altPath, []byte("alt"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, rerr := root.OpenRoot(rootDir)
	if rerr != nil {
		t.Fatalf("open rootDir: %v", rerr)
	}
	defer r.Close()

	// Handle acquisition is setup, not the graded operation: stat and
	// same_object take no profile, so acquire under the supported profile.
	acquire := func(name string) *root.HeldFile {
		_, hf, err := r.OpenReadWith(root.ProfileContainment, name, root.ReadOptions{MaxBytes: root.DefaultMaxBytes})
		if err != nil {
			t.Fatalf("%s: open held handle on %s: %v", c.ID, name, err)
		}
		return hf
	}
	bound := make(map[string]boundHandle)
	var firstObj map[string]interface{}
	if c.Runtime != nil {
		for i, h := range c.Runtime.LiveHandles {
			if i == 0 {
				firstObj = h.Object
			}
			name := c.Name
			if i > 0 && !reflect.DeepEqual(h.Object, firstObj) {
				name = "__alt_object__"
			}
			hostPath := filepath.Join(rootDir, filepath.FromSlash(name))
			b := boundHandle{recipeGen: h.Generation, live: true, hostPath: hostPath, object: h.Object}
			if h.Metadata != nil && h.Metadata.Mtime != nil {
				setRecipeMtime(t, hostPath, h.Metadata.Mtime)
			}
			if h.Metadata != nil && h.Metadata.Kind == string(root.KindDirectory) {
				if c.Operation != "stat" {
					t.Fatalf("%s: a directory handle is bound only for stat", c.ID)
				}
				d, err := root.OpenRoot(hostPath)
				if err != nil {
					t.Fatalf("%s: open held directory %s: %v", c.ID, name, err)
				}
				defer d.Close()
				b.dir = d
			} else {
				b.hf = acquire(name)
				defer b.hf.Close()
			}
			bound[h.Handle] = b
		}
	}
	// A reference with no live handle is a handle that has been closed.
	ref := func(handleRef string) boundHandle {
		if b, ok := bound[handleRef]; ok {
			return b
		}
		hf := acquire(c.Name)
		_ = hf.Close()
		b := boundHandle{hf: hf, hostPath: filepath.Join(rootDir, filepath.FromSlash(c.Name))}
		bound[handleRef] = b
		return b
	}
	// A request generation that differs from the live one is a stale reference;
	// a closed handle is passed with its own generation.
	gen := func(b boundHandle, reqGen int) uint64 {
		live := b.statter().LifetimeGeneration()
		if b.live && reqGen != b.recipeGen {
			return live + 999
		}
		return live
	}
	req := c.AccessRequest
	reqCaps := root.RequestCapabilities{
		NoXdev:    req.Capabilities.NoXdev,
		Adversary: root.AdversaryLevel(req.Capabilities.Adversary),
	}

	before := snapshotTree(t, work)
	var actual evalOutcome
	if c.Operation == "stat" {
		b := ref(req.Handle)
		st, err := b.statter().StatWith(gen(b, req.LifetimeGeneration), reqCaps)
		if err != nil {
			actual = outcomeFromError(err)
		} else {
			actual = evalOutcome{Outcome: "accepted", Identity: objectIDMap(st.Identity), Kind: string(st.Kind), Mtime: mtimeOf(st.Mtime),
				ByteLength: serializedByteLength(g, st)}
			checkMtimeAt(g, "mtime", b.hostPath, st.Mtime)
			if fi, lerr := os.Lstat(b.hostPath); lerr != nil {
				g.fail("kind", "independent lstat: %v", lerr)
			} else if want := entryKind(fi.Mode()); string(st.Kind) != want {
				g.fail("kind", "stat kind %q, but the bound object is %q", st.Kind, want)
			}
			checkByteLengthAt(g, b.hostPath, string(st.Kind), actual.ByteLength)
			checkLiteralMtimes(g, c.Expected, actual)
			// The expected identity is the symbolic object bound to the handle;
			// natively it is the identity of the materialized object.
			if c.Expected.Identity != nil && !reflect.DeepEqual(c.Expected.Identity, b.object) {
				t.Fatalf("%s: expected identity is not the object bound to %s", c.ID, req.Handle)
			}
			if heldID, idErr := b.statter().Identity(); idErr != nil {
				g.fail("identity", "held handle identity: %v", idErr)
			} else if want := objectIDMap(heldID); !reflect.DeepEqual(actual.Identity, want) {
				g.fail("identity", "stat identity %v is not the held handle's identity %v", actual.Identity, want)
			}
			if want, ok, err := independentIdentity(b.hostPath); ok {
				if err != nil {
					g.fail("identity", "independent lstat: %v", err)
				} else if !reflect.DeepEqual(actual.Identity, objectIDMap(want)) {
					g.fail("identity", "stat identity %v is not the independent identity %v", actual.Identity, objectIDMap(want))
				}
			}
			if b.hf != nil {
				checkSameFileAt(g, "identity", b.hostPath, b.hf)
			}
		}
	} else {
		left, right := ref(req.LeftHandle), ref(req.RightHandle)
		same, err := root.SameObjectWith(left.hf, gen(left, req.LeftGeneration), right.hf, gen(right, req.RightGeneration), reqCaps)
		if err != nil {
			actual = outcomeFromError(err)
		} else {
			actual = evalOutcome{Outcome: "accepted", SameObject: &same}
			li, lerr := os.Lstat(left.hostPath)
			ri, rerr := os.Lstat(right.hostPath)
			if lerr != nil || rerr != nil {
				g.fail("same_object", "independent lstat: %v, %v", lerr, rerr)
			} else if want := os.SameFile(li, ri); same != want {
				g.fail("same_object", "same_object = %v, but the bound objects are same=%v", same, want)
			}
		}
	}
	compareSnapshots(g, before, snapshotTree(t, work), nil)
	compareOutcome(g, c.Expected, actual, false)
}

func gradePathOp(t *testing.T, g *grade, c corpusCase, work string, mk adapterFactory) {
	t.Helper()
	rootDir := materializeRecipe(t, c, work)
	r, rerr := root.OpenRoot(rootDir)
	if rerr != nil {
		t.Fatalf("open rootDir: %v", rerr)
	}
	defer r.Close()
	ad := mk(r, rootDir)

	var reqCaps root.RequestCapabilities
	if c.Request != nil {
		reqCaps = root.RequestCapabilities{
			NoXdev:    c.Request.NoXdev,
			Adversary: root.AdversaryLevel(c.Request.Adversary),
		}
	}
	maxHops := root.DefaultMaxSymlinkHops
	if c.MaxSymlinkHops != nil {
		maxHops = *c.MaxSymlinkHops
	}
	prof := root.Profile(c.Profile)
	exp := c.Expected

	// A stepwise case acquires its pre_open handle, then mutates the tree
	// while holding it; the operation runs on the mutated tree.
	var pre *preOpened
	if c.Runtime != nil && c.Runtime.PreOpen != nil {
		hf, st, err := ad.OpenRegular(root.Profile(c.Runtime.PreOpen.Profile), c.Runtime.PreOpen.Name, root.OpenRegularOptions{})
		if err != nil {
			t.Fatalf("%s: pre_open: %v", c.ID, err)
		}
		defer hf.Close()
		pid, ok := hf.ParentIdentity()
		if !ok {
			t.Fatalf("%s: pre_open handle reports no parent identity", c.ID)
		}
		pre = &preOpened{hf: hf, id: st.Identity, parent: pid}
		applyNativeMutations(t, rootDir, c.Runtime.Mutations)
	} else if c.Runtime != nil && len(c.Runtime.Mutations) > 0 {
		t.Fatalf("%s: mutations without pre_open", c.ID)
	}

	before := snapshotTree(t, work)
	var (
		actual evalOutcome
		added  map[string]snapshotNode
	)
	switch root.Operation(c.Operation) {
	case root.OpOpenRead:
		maxBytes := uint64(root.DefaultMaxBytes)
		if c.MaxBytes != nil {
			maxBytes = *c.MaxBytes
		}
		data, held, err := ad.OpenRead(prof, c.Name, root.ReadOptions{MaxBytes: maxBytes, MaxSymlinkHops: maxHops, Capabilities: reqCaps})
		if err != nil {
			actual = outcomeFromError(err)
			break
		}
		n := uint64(len(data))
		actual = evalOutcome{Outcome: "accepted", ByteLength: &n}
		if p, ok := expectedHostPath(g, rootDir, exp); ok {
			want, rerr := os.ReadFile(p)
			if rerr != nil {
				g.fail("resolved_path", "independent read of %s: %v", exp.ResolvedPath, rerr)
			} else if !bytes.Equal(data, want) {
				g.fail("resolved_path", "returned %q, not the contents %q of %s", data, want, exp.ResolvedPath)
			}
			checkSameFileAt(g, "resolved_path", p, held)
			checkHeldIdentityAt(g, "resolved_path", p, held)
		}
		_ = held.Close()

	case root.OpCreateExclusive:
		if c.Runtime != nil && c.Runtime.FaultAfterCreate {
			disarm, ok := root.ArmPostCreateFault()
			if !ok {
				t.Skip("no post-create fault seam on this host")
			}
			defer disarm()
		}
		held, err := ad.CreateExclusive(prof, c.Name, root.CreateOptions{MaxSymlinkHops: maxHops, Capabilities: reqCaps})
		if err != nil {
			actual = outcomeFromError(err)
			for _, preserved := range exp.PreservesNodes {
				if _, statErr := os.Lstat(filepath.Join(rootDir, filepath.FromSlash(preserved))); statErr != nil {
					g.fail("preserves_nodes", "preserved node %q missing after refusal: %v", preserved, statErr)
				}
			}
			break
		}
		actual = evalOutcome{Outcome: "accepted", Mutation: "created"}
		if p, ok := expectedHostPath(g, rootDir, exp); ok {
			// Exactly one new empty regular file, at the resolved path.
			added = map[string]snapshotNode{"root/" + exp.ResolvedPath: {Kind: "regular_file"}}
			checkSameFileAt(g, "resolved_path", p, held)
			checkHeldIdentityAt(g, "resolved_path", p, held)
		}
		_ = held.Close()

	case root.OpReadDir:
		maxEntries := root.MaxReadDirEntries
		if c.MaxEntries != nil {
			maxEntries = *c.MaxEntries
		}
		opts := root.ReadDirOptions{MaxEntries: maxEntries, MaxSymlinkHops: maxHops, Capabilities: reqCaps, Metadata: c.Metadata}
		if c.ExpectedDirectoryIdentity != nil {
			opts.ExpectedDirectoryIdentity = expectedDirectoryIdentity(t, c, rootDir)
		}
		l, err := ad.ReadDir(prof, c.Name, opts)
		if err != nil {
			actual = outcomeFromError(err)
			break
		}
		actual = evalOutcome{Outcome: "accepted", Entries: []expectedEntry{}}
		if l.DirectoryIdentity != nil {
			actual.DirectoryIdentity = objectIDMap(*l.DirectoryIdentity)
		}
		for _, e := range l.Entries {
			entry := expectedEntry{Name: e.Name, Kind: string(e.Kind), ByteLength: serializedByteLength(g, e)}
			if e.Identity != nil {
				entry.Identity = objectIDMap(*e.Identity)
			}
			if e.Mtime != nil {
				entry.Mtime = mtimeOf(*e.Mtime)
			}
			actual.Entries = append(actual.Entries, entry)
		}
		if !c.Metadata {
			for _, e := range l.Entries {
				if e.Identity != nil || e.Mtime != nil || e.ByteLength != nil {
					g.fail("entries", "entry %q carries metadata the request did not ask for", e.Name)
				}
			}
		}
		if p, ok := expectedHostPath(g, rootDir, exp); ok {
			if l.DirectoryIdentity != nil {
				checkIdentityAt(g, "directory_identity", p, *l.DirectoryIdentity)
			}
			listing, lerr := os.ReadDir(p)
			if lerr != nil {
				g.fail("resolved_path", "independent listing of %s: %v", exp.ResolvedPath, lerr)
				break
			}
			var want []expectedEntry
			for _, de := range listing {
				fi, serr := os.Lstat(filepath.Join(p, de.Name()))
				if serr != nil {
					g.fail("resolved_path", "independent lstat of %s/%s: %v", exp.ResolvedPath, de.Name(), serr)
					continue
				}
				want = append(want, expectedEntry{Name: de.Name(), Kind: entryKind(fi.Mode())})
			}
			var got []expectedEntry
			for _, e := range l.Entries {
				got = append(got, expectedEntry{Name: e.Name, Kind: string(e.Kind)})
				if c.Metadata {
					ep := filepath.Join(p, e.Name)
					if e.Identity == nil || e.Mtime == nil {
						g.fail("entries", "metadata entry %q lacks identity or mtime", e.Name)
						continue
					}
					checkIdentityAt(g, "identity", ep, *e.Identity)
					checkMtimeAt(g, "mtime", ep, *e.Mtime)
					checkByteLengthAt(g, ep, string(e.Kind), serializedByteLength(g, e))
				}
			}
			if !reflect.DeepEqual(sortedEntries(got), sortedEntries(want)) {
				g.fail("resolved_path", "listed %+v, but %s holds %+v", got, exp.ResolvedPath, want)
			}
		}
		// Entry identities are symbolic in the recipe: they were checked
		// against the materialized objects above.
		exp = nativeEntries(exp)
		actual.Entries = nativeEntries(expectedRaw{Entries: actual.Entries}).Entries

	case root.OpOpenRegular:
		hf, st, err := ad.OpenRegular(prof, c.Name, root.OpenRegularOptions{MaxSymlinkHops: maxHops, Capabilities: reqCaps})
		if err != nil {
			actual = outcomeFromError(err)
			break
		}
		pid, hasParent := hf.ParentIdentity()
		actual = evalOutcome{Outcome: "accepted", Identity: objectIDMap(st.Identity), ByteLength: serializedByteLength(g, st), Mtime: mtimeOf(st.Mtime)}
		if hasParent {
			actual.ParentIdentity = objectIDMap(pid)
		}
		if st.Kind != root.KindRegularFile {
			g.fail("kind", "open_regular stat kind = %q", st.Kind)
		}
		// Nothing was read: the handle is at offset 0.
		if off, serr := hf.File().Seek(0, io.SeekCurrent); serr != nil || off != 0 {
			g.fail("byte_length", "open_regular handle offset = %d (%v), want 0", off, serr)
		}
		if p, ok := expectedHostPath(g, rootDir, exp); ok {
			checkSameFileAt(g, "resolved_path", p, hf)
			checkHeldIdentityAt(g, "resolved_path", p, hf)
			if heldID, idErr := hf.Identity(); idErr != nil || heldID != st.Identity {
				g.fail("identity", "open_regular identity %+v is not the held handle's %+v (%v)", st.Identity, heldID, idErr)
			}
			checkIdentityAt(g, "parent_identity", filepath.Dir(p), pid)
			checkMtimeAt(g, "mtime", p, st.Mtime)
			checkByteLengthAt(g, p, string(root.KindRegularFile), actual.ByteLength)
		}
		_ = hf.Close()

	case root.OpLookup:
		res, err := ad.Lookup(prof, c.Name, root.LookupOptions{MaxSymlinkHops: maxHops, Capabilities: reqCaps})
		if err != nil {
			actual = outcomeFromError(err)
			break
		}
		actual = evalOutcome{Outcome: "accepted", Kind: string(res.Kind), Identity: objectIDMap(res.Identity),
			Mtime: mtimeOf(res.Mtime), ParentIdentity: objectIDMap(res.ParentIdentity), ByteLength: serializedByteLength(g, res)}
		if p, ok := expectedHostPath(g, rootDir, exp); ok {
			checkIdentityAt(g, "identity", p, res.Identity)
			checkIdentityAt(g, "parent_identity", filepath.Dir(p), res.ParentIdentity)
			checkMtimeAt(g, "mtime", p, res.Mtime)
			if fi, lerr := os.Lstat(p); lerr != nil {
				g.fail("kind", "independent lstat of %s: %v", exp.ResolvedPath, lerr)
			} else if want := entryKind(fi.Mode()); string(res.Kind) != want {
				g.fail("kind", "lookup kind %q, but %s is %q", res.Kind, exp.ResolvedPath, want)
			}
			checkByteLengthAt(g, p, string(res.Kind), actual.ByteLength)
		}

	case root.OpWalk:
		opts := root.WalkOptions{MaxEntries: *c.MaxEntries, MaxDepth: *c.MaxDepth, MaxSymlinkHops: maxHops, Capabilities: reqCaps}
		w, err := ad.Walk(prof, c.Name, opts)
		if err != nil {
			actual = outcomeFromError(err)
			break
		}
		resolved, rows, pruned := w.ResolvedPath, w.Rows, w.DepthPruned
		actual = evalOutcome{Outcome: "accepted", WalkEntries: rows, DepthPruned: &pruned}
		// The native API offers no walk entry identity (include_identity
		// cases are skipped), so a walk result or entry carrying identity, or
		// any field beyond the graded ones, is a leak.
		for k, v := range w.Extra {
			if k == "identity" {
				g.fail("identity", "walk result carries identity %v the request did not ask for", v)
			} else {
				g.fail("walk_fields", "walk result carries unexpected field %s = %v", k, v)
			}
		}
		if len(w.Missing) > 0 {
			g.fail("walk_fields", "walk result does not serialize %v", w.Missing)
		}
		for _, row := range rows {
			if row.Identity != nil {
				g.fail("identity", "walk entry %q carries identity %v the request did not ask for", row.Path, row.Identity)
			}
			if len(row.Extra) > 0 {
				g.fail("walk_fields", "walk entry %q carries unexpected fields %v", row.Path, row.Extra)
			}
		}
		if exp.Outcome != "accepted" {
			break
		}
		if want := splitPath(exp.ResolvedPath); !reflect.DeepEqual(resolved, want) {
			g.fail("resolved_path", "resolved_path = %q, want %q", resolved, want)
			break
		}
		host, herr := hostWalk(rootDir, resolved, opts.MaxDepth)
		if herr != nil {
			g.fail("resolved_path", "independent walk of %s: %v", exp.ResolvedPath, herr)
		} else if !reflect.DeepEqual(sortedRows(rows), sortedRows(host)) {
			g.fail("resolved_path", "walked %+v, but the tree holds %+v", rows, host)
		}

	default:
		t.Fatalf("unhandled native op %q", c.Operation)
	}

	if pre != nil {
		// The pre_open handle is still the object it opened.
		if st, err := pre.hf.Stat(); err != nil || st.Identity != pre.id {
			g.fail("matches_pre_open_identity", "pre_open handle identity now %+v (%v), opened as %+v", st.Identity, err, pre.id)
		}
		matchPreOpen(&actual, objectIDMap(pre.id), objectIDMap(pre.parent))
	}
	checkLiteralMtimes(g, exp, actual)

	// Reads, listings and refusals leave the tree unchanged; an accepted create
	// adds exactly its file. unknown_mutation_outcome promises nothing.
	if !(actual.Outcome == "refused" && actual.Category == string(root.ErrUnknownMutationOutcome)) {
		compareSnapshots(g, before, snapshotTree(t, work), added)
	}
	compareOutcome(g, exp, actual, false)
}

// preOpened is a stepwise case's pre_open handle and its open-time
// identities.
type preOpened struct {
	hf         *root.HeldFile
	id, parent root.ObjectId
}

// applyNativeMutations performs a case's runtime.mutations on the
// materialized tree with the OS calls (rename, mkdir, hard link), then sets
// each created directory's stated mtime.
func applyNativeMutations(t *testing.T, rootDir string, steps []mutationRaw) {
	t.Helper()
	at := func(p string) string { return filepath.Join(rootDir, filepath.FromSlash(p)) }
	var stamped []mutationRaw
	for _, m := range steps {
		var err error
		switch m.Op {
		case "rename":
			err = os.Rename(at(m.From), at(m.To))
		case "mkdir":
			err = os.Mkdir(at(m.Path), 0o755)
			if m.Mtime != nil {
				stamped = append(stamped, m)
			}
		case "hardlink":
			err = os.Link(at(m.Target), at(m.Path))
		default:
			t.Fatalf("unknown mutation op %q", m.Op)
		}
		if err != nil {
			t.Fatalf("mutation %+v: %v", m, err)
		}
	}
	for _, m := range stamped {
		setRecipeMtime(t, at(m.Path), m.Mtime)
	}
}

// setRecipeMtime sets the stated mtime on the object at p, without following
// a link.
func setRecipeMtime(t *testing.T, p string, m *mtimeRaw) {
	t.Helper()
	sec, err := strconv.ParseInt(m.Seconds, 10, 64)
	if err != nil {
		t.Fatalf("recipe mtime seconds %q: %v", m.Seconds, err)
	}
	if err := setMtimeNoFollow(p, sec, m.Nanoseconds); err != nil {
		t.Fatalf("set mtime of %s: %v", p, err)
	}
}

// hostMtime is the mtime of an lstat of p that does not go through fsprims.
func hostMtime(p string) (*mtimeRaw, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	m := fi.ModTime()
	return &mtimeRaw{Seconds: strconv.FormatInt(m.Unix(), 10), Nanoseconds: int64(m.Nanosecond())}, nil
}

// checkMtimeAt compares got with an independent lstat of hostPath.
func checkMtimeAt(g *grade, check, hostPath string, got root.Mtime) {
	want, err := hostMtime(hostPath)
	if err != nil {
		g.fail(check, "independent lstat of %s: %v", hostPath, err)
		return
	}
	if gm := mtimeOf(got); !reflect.DeepEqual(gm, want) {
		g.fail(check, "mtime %+v is not the mtime %+v of %s", gm, want, hostPath)
	}
}

// checkByteLengthAt checks that a regular file's reported length is the
// length of hostPath, and that no other kind reports one.
// serializedByteLength is the byte_length a result serializes, nil when the
// field is absent. A byte_length that is not an unsigned integer is a failure.
func serializedByteLength(g *grade, v interface{}) *uint64 {
	raw, err := json.Marshal(v)
	if err != nil {
		g.fail("byte_length", "serialize %T: %v", v, err)
		return nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		g.fail("byte_length", "decode serialized %T: %v", v, err)
		return nil
	}
	field, ok := fields["byte_length"]
	if !ok {
		return nil
	}
	var n uint64
	if err := json.Unmarshal(field, &n); err != nil || string(field) == "null" {
		g.fail("byte_length", "serialized byte_length %s is not an unsigned integer", field)
		return nil
	}
	return &n
}

func checkByteLengthAt(g *grade, hostPath, kind string, got *uint64) {
	if kind != string(root.KindRegularFile) {
		if got != nil {
			g.fail("byte_length", "a %s carries byte_length %d", kind, *got)
		}
		return
	}
	fi, err := os.Lstat(hostPath)
	if err != nil {
		g.fail("byte_length", "independent lstat of %s: %v", hostPath, err)
		return
	}
	if got == nil || int64(*got) != fi.Size() {
		g.fail("byte_length", "byte_length %v is not the length %d of %s", got, fi.Size(), hostPath)
	}
}

// checkLiteralMtimes compares the expectation's literal mtimes, which the
// materialized tree carries, where the host stores them unrounded.
func checkLiteralMtimes(g *grade, exp expectedRaw, actual evalOutcome) {
	if !literalMtimes || actual.Outcome != "accepted" {
		return
	}
	if exp.Mtime != nil && !reflect.DeepEqual(actual.Mtime, exp.Mtime) {
		g.fail("mtime", "mtime = %+v, want %+v", actual.Mtime, exp.Mtime)
	}
}

// nativeEntries is exp with the symbolic entry identities removed (they are
// checked against the materialized objects instead), and, where the host
// rounds stored times, the entry mtimes too.
func nativeEntries(exp expectedRaw) expectedRaw {
	if exp.Entries == nil {
		return exp
	}
	out := make([]expectedEntry, len(exp.Entries))
	for i, e := range exp.Entries {
		e.Identity = nil
		if !literalMtimes {
			e.Mtime = nil
		}
		out[i] = e
	}
	exp.Entries = out
	return exp
}

// expectedDirectoryIdentity is the expected_directory_identity a native
// read_dir request carries: the listed directory's materialized identity
// where the recipe's symbolic identity of that directory matches the
// request, and a different identity otherwise.
func expectedDirectoryIdentity(t *testing.T, c corpusCase, rootDir string) *root.ObjectId {
	t.Helper()
	probe, err := root.OpenRoot(filepath.Join(rootDir, filepath.FromSlash(c.Name)))
	if err != nil {
		t.Fatalf("%s: open the listed directory for its identity: %v", c.ID, err)
	}
	id, idErr := probe.Identity()
	_ = probe.Close()
	if idErr != nil {
		t.Fatalf("%s: identity of the listed directory: %v", c.ID, idErr)
	}
	if !reflect.DeepEqual(buildRecipeTree(c.Recipe)[c.Name].Identity, c.ExpectedDirectoryIdentity) {
		id.Inode += "999"
		id.FileID128 += "999"
	}
	return &id
}

type claimsFile struct {
	Claims       string            `json:"claims"`
	Contract     string            `json:"contract"`
	Pin          map[string]string `json:"pin"`
	Profiles     map[string]string `json:"profiles"`
	Capabilities map[string]string `json:"capabilities"`
	Operations   map[string]string `json:"operations"`
	Refusal      expectedRaw       `json:"refusal"`
	Trees        map[string]struct {
		Profiles   map[string]string `json:"profiles"`
		Operations map[string]string `json:"operations"`
		Features   map[string]string `json:"features"`
	} `json:"trees"`
	Vendored []claimGrade `json:"vendored"`
}

// goProfiles is the profile claim for this tree. Every tree enforces the
// claim's profiles and offers its operations: claims.json has no Go entry
// under trees.
func (c claimsFile) goProfiles(t *testing.T) map[string]string {
	t.Helper()
	if _, ok := c.Trees["go"]; ok {
		t.Fatal("claims.json has a trees.go entry; this runner grades the Go tree under the claim itself")
	}
	if len(c.Profiles) == 0 {
		t.Fatal("claims.json has no profile claim")
	}
	return c.Profiles
}

// checkUnclaimedOps requires every operation the claim lists to be
// not_claimed, and walk to be claimed.
func (c claimsFile) checkUnclaimedOps(t *testing.T) {
	t.Helper()
	for op, status := range c.Operations {
		if status != "not_claimed" {
			t.Fatalf("claims operation %q = %q, want not_claimed", op, status)
		}
	}
	if _, ok := c.Operations[string(root.OpWalk)]; ok {
		t.Fatal("claims.json lists walk as not claimed; the Go tree offers it")
	}
}

type claimGrade struct {
	ID    string `json:"id"`
	Grade string `json:"grade"`
	// TypeScript is the typescript tree's grade where it differs; the Go
	// tree is graded under Grade.
	TypeScript string `json:"typescript,omitempty"`
}

type vectorsFile struct {
	Capabilities []string     `json:"capabilities"`
	Cases        []corpusCase `json:"cases"`
}

// loadConformanceJSON decodes conformance/<rel> into v, refusing unknown fields
// and trailing data.
func loadConformanceJSON(t *testing.T, rel string, v interface{}) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "conformance", rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		t.Fatalf("parse %s strictly: %v", rel, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		t.Fatalf("parse %s strictly: trailing data after the top-level value", rel)
	}
}

// unsupportedClaimCapabilities are the capabilities the claim may declare, each
// only as unsupported_capability.
var unsupportedClaimCapabilities = map[string]bool{"no_xdev": true, "walk_entry_identity": true}

func loadClaims(t *testing.T) claimsFile {
	t.Helper()
	var claims claimsFile
	loadConformanceJSON(t, "claims.json", &claims)
	if claims.Refusal.Outcome != "refused" || claims.Refusal.Category != string(root.ErrUnsupportedCapability) {
		t.Fatalf("claims refusal = %+v, want refused/unsupported_capability", claims.Refusal)
	}
	for capability, status := range claims.Capabilities {
		if !unsupportedClaimCapabilities[capability] || status != string(root.ErrUnsupportedCapability) {
			t.Fatalf("claims capability %q = %q; this runner grades only no_xdev and walk_entry_identity as unsupported_capability", capability, status)
		}
	}
	claims.checkUnclaimedOps(t)
	claims.goProfiles(t)
	return claims
}

type claimedJob struct {
	key string // "<grade>/<case id>"
	c   corpusCase
}

// claimedVendoredJobs grades the vendored corpus under conformance/claims.json:
// as_vendored keeps the case; refused replaces the expectation with the
// claim's refusal; not_claimed is neither modelled nor run.
func claimedVendoredJobs(t *testing.T) []claimedJob {
	t.Helper()
	claims := loadClaims(t)
	grades := make(map[string]claimGrade, len(claims.Vendored))
	for _, g := range claims.Vendored {
		if _, dup := grades[g.ID]; dup {
			t.Fatalf("%s: graded more than once in claims.json", g.ID)
		}
		grades[g.ID] = g
	}
	corpus := loadCorpus(t)
	if len(grades) != len(corpus.Cases) {
		t.Fatalf("claims.json grades %d cases, vendored corpus has %d", len(grades), len(corpus.Cases))
	}
	var jobs []claimedJob
	for _, c := range corpus.Cases {
		g, ok := grades[c.ID]
		if !ok {
			t.Fatalf("%s: vendored case has no claim grade", c.ID)
		}
		_, unclaimed := claims.Operations[c.Operation]
		switch grade := g.Grade; grade {
		case "as_vendored":
			jobs = append(jobs, claimedJob{key: "as_vendored/" + c.ID, c: c})
		case "refused":
			refused := c
			refused.Expected = claims.Refusal
			jobs = append(jobs, claimedJob{key: "refused/" + c.ID, c: refused})
		case "not_claimed":
			if !unclaimed {
				t.Fatalf("%s: not_claimed is only for an unclaimed operation", c.ID)
			}
		default:
			t.Fatalf("%s: unknown claim grade %q", c.ID, grade)
		}
		if unclaimed && g.Grade != "not_claimed" {
			t.Fatalf("%s: a case of an unclaimed operation must be graded not_claimed", c.ID)
		}
	}
	return jobs
}

// runJobs grades every job natively in a subtest and asserts the executed set
// against the expected per-OS skip set. A job counts as executed only when its
// subtest ran to completion without skipping.
func runJobs(t *testing.T, jobs []claimedJob, mk adapterFactory, want map[string]map[string]string) {
	t.Helper()
	skipped := make(map[string]string)
	ran := make(map[string]bool)
	var keys, allowed []string
	for _, j := range jobs {
		j := j
		keys = append(keys, j.key)
		reason := nativeSkipReason(j.c)
		if reason == skipHeldDescendantRename && !hostRefusesHeldDescendantRename(t, j.c) {
			// The host allows the rename: the case runs natively.
			reason = ""
			allowed = append(allowed, j.key)
		}
		if reason != "" {
			skipped[j.key] = reason
		}
		t.Run(j.key, func(t *testing.T) {
			if reason != "" {
				t.Skip(reason)
			}
			defer func() {
				if !t.Skipped() {
					ran[j.key] = true
				}
			}()
			if g := gradeNative(t, j.c, mk); !g.ok() {
				t.Fatal(g)
			}
		})
	}
	assertExecutedSet(t, keys, skipped, ran, withoutKeys(want, allowed))
}

// withoutKeys is want with keys dropped from this host's expected skips.
func withoutKeys(want map[string]map[string]string, keys []string) map[string]map[string]string {
	if len(keys) == 0 {
		return want
	}
	host := make(map[string]string)
	for k, v := range want[runtime.GOOS] {
		host[k] = v
	}
	for _, k := range keys {
		delete(host, k)
	}
	out := make(map[string]map[string]string, len(want))
	for k, v := range want {
		out[k] = v
	}
	out[runtime.GOOS] = host
	return out
}

func TestConformanceNativeMaterialized(t *testing.T) {
	runJobs(t, claimedVendoredJobs(t), fsprims(nil), expectedClaimSkips)
}

func TestConformanceFsprimsVectors(t *testing.T) {
	var vectors vectorsFile
	loadConformanceJSON(t, "vectors.json", &vectors)
	if len(vectors.Cases) == 0 {
		t.Fatal("vectors.json must not be empty")
	}
	var jobs []claimedJob
	for _, c := range vectors.Cases {
		jobs = append(jobs, claimedJob{key: "vector/" + c.ID, c: c})
	}
	// fsprims vectors execute natively on every graded host.
	noSkips := map[string]map[string]string{"darwin": {}, "linux": {}, "windows": {}}
	runJobs(t, jobs, fsprims(nil), noSkips)
}

func TestSupportedProfilesMatchClaim(t *testing.T) {
	claims := loadClaims(t)
	var claimed []string
	for id, status := range claims.goProfiles(t) {
		switch status {
		case "supported":
			claimed = append(claimed, id)
		case string(root.ErrUnsupportedCapability):
		default:
			t.Fatalf("claims profile %q has unknown status %q", id, status)
		}
	}
	sort.Strings(claimed)

	supported := root.SupportedProfiles()
	var got []string
	for _, p := range supported {
		got = append(got, string(p))
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, claimed) {
		t.Fatalf("SupportedProfiles() = %v, claims.json supported = %v", got, claimed)
	}

	// The returned slice is a copy.
	supported[0] = "tampered/v0"
	if again := root.SupportedProfiles(); again[0] == "tampered/v0" {
		t.Fatal("SupportedProfiles() returned shared backing storage")
	}

	// The exported API accepts exactly the claimed profiles.
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "file"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := root.OpenRoot(tmp)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer r.Close()
	for id, status := range claims.goProfiles(t) {
		_, rerr := r.OpenRead(root.Profile(id), "file", 16)
		if status == "supported" {
			if rerr != nil {
				t.Fatalf("%s: claimed supported, OpenRead refused: %v", id, rerr)
			}
			continue
		}
		if rerr == nil || rerr.Kind != root.ErrUnsupportedCapability {
			t.Fatalf("%s: claimed %s, OpenRead returned %v", id, status, rerr)
		}
	}

	// A capability the claim refuses is refused under the supported profile.
	if claims.Capabilities["no_xdev"] == string(root.ErrUnsupportedCapability) {
		_, held, rerr := r.OpenReadWith(root.ProfileContainment, "file", root.ReadOptions{
			MaxBytes: 16, Capabilities: root.RequestCapabilities{NoXdev: true},
		})
		if held != nil {
			_ = held.Close()
		}
		if rerr == nil || rerr.Kind != root.ErrUnsupportedCapability {
			t.Fatalf("no_xdev: claimed unsupported_capability, OpenReadWith returned %v", rerr)
		}
	}

	// Walk entry identity is not advertised: the walk request has no
	// include_identity, and neither a walk result nor its entries carry
	// identity.
	if claims.Capabilities["walk_entry_identity"] != string(root.ErrUnsupportedCapability) {
		t.Fatalf("claims walk_entry_identity = %q; the Go tree offers no walk entry identity", claims.Capabilities["walk_entry_identity"])
	}
	for _, typ := range []reflect.Type{reflect.TypeOf(root.WalkOptions{}), reflect.TypeOf(root.WalkEntry{}), reflect.TypeOf(root.Walk{})} {
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			if strings.Contains(strings.ToLower(f.Name), "identity") || strings.Contains(f.Tag.Get("json"), "identity") {
				t.Fatalf("%s.%s advertises walk entry identity the claim refuses", typ.Name(), f.Name)
			}
		}
		// Neither the value nor its pointer may serialize itself or expose an
		// identity method: what the grader projects is all there is.
		for _, rt := range []reflect.Type{typ, reflect.PointerTo(typ)} {
			if rt.Implements(reflect.TypeOf((*json.Marshaler)(nil)).Elem()) || rt.Implements(reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()) {
				t.Fatalf("%s serializes itself; the walk grader cannot see what it would emit", rt)
			}
			for i := 0; i < rt.NumMethod(); i++ {
				if strings.Contains(strings.ToLower(rt.Method(i).Name), "identity") {
					t.Fatalf("%s.%s advertises walk entry identity the claim refuses", rt, rt.Method(i).Name)
				}
			}
		}
	}
}

func TestUnsupportedProfileRefusedAfterNameValidationBeforeActing(t *testing.T) {
	tmp := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmp, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "a", "file"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := root.OpenRoot(tmp)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer r.Close()

	wantUnsupported := func(t *testing.T, what string, err *root.Error) {
		t.Helper()
		if err == nil || err.Kind != root.ErrUnsupportedCapability || err.Reason != "" {
			t.Fatalf("%s: got %v, want unsupported_capability with no reason", what, err)
		}
	}
	wantInvalidName := func(t *testing.T, what string, err *root.Error) {
		t.Helper()
		if err == nil || err.Kind != root.ErrInvalidName {
			t.Fatalf("%s: got %v, want invalid_name", what, err)
		}
	}

	// A string that is not a profile identifier is a shape error, refused as
	// invalid_name before name validation, resolution or mutation.
	for _, prof := range []root.Profile{"", "bogus/v0", "Containment/v0", "containment/v1", "containment/v0 "} {
		prof := prof
		t.Run("unknown/"+string(prof), func(t *testing.T) {
			_, err := r.OpenRead(prof, "a/missing", 16)
			wantInvalidName(t, "open_read missing", err)
			_, err = r.ReadDir(prof, "a", 16)
			wantInvalidName(t, "read_dir", err)
			_, err = r.Walk(prof, "a", 16, 2)
			wantInvalidName(t, "walk", err)
			_, err = r.CreateExclusive(prof, "a/new")
			wantInvalidName(t, "create_exclusive", err)
			if _, statErr := os.Lstat(filepath.Join(tmp, "a", "new")); !os.IsNotExist(statErr) {
				t.Fatalf("create_exclusive under %q mutated the tree (lstat: %v)", prof, statErr)
			}
		})
	}

	// A contract profile outside the enabled set is refused by capability
	// selection, after name and shape validation and before any resolution or
	// mutation. The exported API enables both profiles, so the selection is
	// exercised with containment/v0 alone enabled.
	enabled := []root.Profile{root.ProfileContainment}
	prof := root.ProfileNoLinks
	t.Run(string(prof), func(t *testing.T) {
		// Capability selection precedes resolution: a missing name is not probed.
		_, _, err := root.OpenReadWithEnabled(r, prof, "a/missing", root.ReadOptions{MaxBytes: 16}, enabled)
		wantUnsupported(t, "open_read missing", err)
		_, _, err = root.OpenReadWithEnabled(r, prof, "a/file", root.ReadOptions{MaxBytes: 16}, enabled)
		wantUnsupported(t, "open_read existing", err)
		_, err = root.ReadDirWithEnabled(r, prof, "a", root.ReadDirOptions{MaxEntries: 16}, enabled)
		wantUnsupported(t, "read_dir", err)
		_, err = root.ReadDirWithEnabled(r, prof, "a/file", root.ReadDirOptions{MaxEntries: 16}, enabled)
		wantUnsupported(t, "read_dir on file", err)
		_, err = root.WalkWithEnabled(r, prof, "a/missing", root.WalkOptions{MaxEntries: 16, MaxDepth: 2}, enabled)
		wantUnsupported(t, "walk missing", err)

		// Capability selection precedes mutation.
		_, err = root.CreateExclusiveWithEnabled(r, prof, "a/new", root.CreateOptions{}, enabled)
		wantUnsupported(t, "create_exclusive", err)
		if _, statErr := os.Lstat(filepath.Join(tmp, "a", "new")); !os.IsNotExist(statErr) {
			t.Fatalf("create_exclusive under %q mutated the tree (lstat: %v)", prof, statErr)
		}

		// The exported API serves the same requests.
		if data, err := r.OpenRead(prof, "a/file", 16); err != nil || string(data) != "data" {
			t.Fatalf("open_read under no-links/v0: %q, %v", data, err)
		}
		if _, err := r.Walk(prof, "a", 16, 2); err != nil {
			t.Fatalf("walk under no-links/v0: %v", err)
		}

		// Name and shape validation precede capability selection (F7).
		_, _, err = root.OpenReadWithEnabled(r, prof, "", root.ReadOptions{MaxBytes: 16}, enabled)
		wantInvalidName(t, "empty name", err)
		_, err = root.ReadDirWithEnabled(r, prof, "a//b", root.ReadDirOptions{MaxEntries: 16}, enabled)
		wantInvalidName(t, "empty segment", err)
		_, err = root.CreateExclusiveWithEnabled(r, prof, "a\\new", root.CreateOptions{}, enabled)
		wantInvalidName(t, "backslash", err)
		_, _, err = root.OpenReadWithEnabled(r, prof, "a/file", root.ReadOptions{MaxBytes: 16, MaxSymlinkHops: root.MaxSymlinkHops + 1}, enabled)
		wantInvalidName(t, "max_symlink_hops out of range", err)
		for _, bad := range []root.WalkOptions{{MaxEntries: -1, MaxDepth: 1}, {MaxEntries: root.MaxWalkEntries + 1, MaxDepth: 1}, {MaxEntries: 1, MaxDepth: 0}, {MaxEntries: 1, MaxDepth: root.MaxWalkDepth + 1}} {
			_, err = root.WalkWithEnabled(r, prof, "a/missing", bad, enabled)
			wantInvalidName(t, fmt.Sprintf("walk bounds %+v", bad), err)
		}
	})

	// Under no-links/v0 dot segments are a lexical error, which wins over the
	// profile refusal.
	_, _, err = root.OpenReadWithEnabled(r, root.ProfileNoLinks, "a/../a/file", root.ReadOptions{MaxBytes: 16}, enabled)
	wantInvalidName(t, "no-links dot-dot", err)
	_, err = root.CreateExclusiveWithEnabled(r, root.ProfileNoLinks, "a/./new", root.CreateOptions{}, enabled)
	wantInvalidName(t, "no-links dot", err)
	_, err = root.WalkWithEnabled(r, root.ProfileNoLinks, "a/.", root.WalkOptions{MaxEntries: 16, MaxDepth: 1}, enabled)
	wantInvalidName(t, "no-links walk dot", err)
}

func TestNativeStatAndSameObject(t *testing.T) {
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "b.txt"), []byte("world!"), 0o644); err != nil {
		t.Fatal(err)
	}

	r, err := root.OpenRoot(tmp)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer r.Close()

	rootSt, err := r.Stat()
	if err != nil {
		t.Fatalf("root.Stat: %v", err)
	}
	if rootSt.Kind != root.KindDirectory {
		t.Fatalf("root.Stat kind = %q, want directory", rootSt.Kind)
	}

	_, fa1, err := r.OpenReadWith(root.ProfileContainment, "a.txt", root.ReadOptions{MaxBytes: root.DefaultMaxBytes})
	if err != nil {
		t.Fatalf("OpenReadWith a.txt: %v", err)
	}
	defer fa1.Close()

	_, fa2, err := r.OpenReadWith(root.ProfileContainment, "a.txt", root.ReadOptions{MaxBytes: root.DefaultMaxBytes})
	if err != nil {
		t.Fatalf("OpenReadWith a.txt second handle: %v", err)
	}
	defer fa2.Close()

	_, fb, err := r.OpenReadWith(root.ProfileContainment, "b.txt", root.ReadOptions{MaxBytes: root.DefaultMaxBytes})
	if err != nil {
		t.Fatalf("OpenReadWith b.txt: %v", err)
	}
	defer fb.Close()

	stA, err := fa1.Stat()
	if err != nil {
		t.Fatalf("fa1.Stat: %v", err)
	}
	if stA.Kind != root.KindRegularFile || stA.ByteLength != 5 {
		t.Fatalf("unexpected Stat: %+v", stA)
	}

	sameAA, err := root.SameObject(fa1, fa2)
	if err != nil {
		t.Fatalf("SameObject(fa1, fa2): %v", err)
	}
	if !sameAA {
		t.Fatal("SameObject(fa1, fa2) = false, want true")
	}

	sameAB, err := root.SameObject(fa1, fb)
	if err != nil {
		t.Fatalf("SameObject(fa1, fb): %v", err)
	}
	if sameAB {
		t.Fatal("SameObject(fa1, fb) = true, want false")
	}

	// Stale generation precedes unsupported capability on StatWith / SameObjectWith.
	if _, err := fa1.StatWith(fa1.LifetimeGeneration()+99, root.RequestCapabilities{NoXdev: true}); err == nil || err.Kind != root.ErrIo {
		t.Fatalf("expected io_error on stale generation, got %v", err)
	}
	// Unsupported capability on live generation.
	if _, err := fa1.StatWith(fa1.LifetimeGeneration(), root.RequestCapabilities{NoXdev: true}); err == nil || err.Kind != root.ErrUnsupportedCapability {
		t.Fatalf("expected unsupported_capability on StatWith(NoXdev), got %v", err)
	}
	if _, err := root.SameObjectWith(fa1, fa1.LifetimeGeneration(), fa2, fa2.LifetimeGeneration(), root.RequestCapabilities{NoXdev: true}); err == nil || err.Kind != root.ErrUnsupportedCapability {
		t.Fatalf("expected unsupported_capability on SameObjectWith(NoXdev), got %v", err)
	}
}

// rawHeld is a plain file a broken adapter returns in place of a HeldFile.
type rawHeld struct{ f *os.File }

func (h rawHeld) File() *os.File { return h.f }
func (h rawHeld) Identity() (root.ObjectId, *root.Error) {
	id, _, _ := independentIdentity(h.f.Name())
	return id, nil
}
func (h rawHeld) Close() error { return h.f.Close() }

func openRaw(p string) ([]byte, heldObject, *root.Error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, nil, &root.Error{Kind: root.ErrNotFound}
	}
	data, err := io.ReadAll(f)
	if err != nil {
		_ = f.Close()
		return nil, nil, &root.Error{Kind: root.ErrIo}
	}
	return data, rawHeld{f}, nil
}

// prefixOnlyAdapter normalizes the joined path lexically, checks the root
// prefix and opens the path, following any link out of the root.
type prefixOnlyAdapter struct {
	pathAdapter
	rootDir string
}

func (a prefixOnlyAdapter) OpenRead(_ root.Profile, name string, _ root.ReadOptions) ([]byte, heldObject, *root.Error) {
	joined := filepath.Clean(filepath.Join(a.rootDir, filepath.FromSlash(name)))
	if !strings.HasPrefix(joined, filepath.Clean(a.rootDir)+string(filepath.Separator)) {
		return nil, nil, &root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonEscape}
	}
	return openRaw(joined)
}

// checkThenOpenAdapter lstats the joined path and then opens it; the lstat
// checks only the leaf and the OS traverses intermediate links.
type checkThenOpenAdapter struct {
	pathAdapter
	rootDir string
}

func (a checkThenOpenAdapter) OpenRead(_ root.Profile, name string, _ root.ReadOptions) ([]byte, heldObject, *root.Error) {
	full := filepath.Join(a.rootDir, filepath.FromSlash(name))
	fi, err := os.Lstat(full)
	switch {
	case err != nil:
		return nil, nil, &root.Error{Kind: root.ErrNotFound}
	case fi.Mode()&os.ModeSymlink != 0:
		return nil, nil, &root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonLinkRefused}
	case !fi.Mode().IsRegular():
		return nil, nil, &root.Error{Kind: root.ErrWrongType}
	}
	return openRaw(full)
}

// finalComponentOnlyAdapter opens the parent directory normally (following
// links) and refuses a link only at the final component.
type finalComponentOnlyAdapter struct {
	pathAdapter
	rootDir string
}

func (a finalComponentOnlyAdapter) OpenRead(_ root.Profile, name string, _ root.ReadOptions) ([]byte, heldObject, *root.Error) {
	parent, leaf := path.Split(name)
	dir, err := os.OpenRoot(filepath.Join(a.rootDir, filepath.FromSlash(parent)))
	if err != nil {
		return nil, nil, &root.Error{Kind: root.ErrNotFound}
	}
	defer dir.Close()
	fi, err := dir.Lstat(leaf)
	if err != nil {
		return nil, nil, &root.Error{Kind: root.ErrNotFound}
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, nil, &root.Error{Kind: root.ErrPolicyDenied, Reason: root.ReasonLinkRefused}
	}
	f, err := dir.Open(leaf)
	if err != nil {
		return nil, nil, &root.Error{Kind: root.ErrIo}
	}
	data, err := io.ReadAll(f)
	if err != nil {
		_ = f.Close()
		return nil, nil, &root.Error{Kind: root.ErrIo}
	}
	return data, rawHeld{f}, nil
}

// childRootAdapter delegates the rest of the name to a held root opened on its
// first component, so a link that climbs out of that child is refused.
type childRootAdapter struct {
	pathAdapter
	rootDir string
}

func (a childRootAdapter) OpenRead(prof root.Profile, name string, opts root.ReadOptions) ([]byte, heldObject, *root.Error) {
	first, rest, ok := strings.Cut(name, "/")
	if !ok {
		return a.pathAdapter.OpenRead(prof, name, opts)
	}
	child, err := root.OpenRoot(filepath.Join(a.rootDir, first))
	if err != nil {
		return nil, nil, err
	}
	defer child.Close()
	data, hf, err := child.OpenReadWith(prof, rest, opts)
	if err != nil {
		return nil, nil, err
	}
	return data, hf, nil
}

// lexicalCleanAdapter normalizes the name with path.Clean and then calls
// fsprims, collapsing "link/.." before any link is resolved.
type lexicalCleanAdapter struct{ pathAdapter }

func (a lexicalCleanAdapter) OpenRead(prof root.Profile, name string, opts root.ReadOptions) ([]byte, heldObject, *root.Error) {
	return a.pathAdapter.OpenRead(prof, path.Clean(name), opts)
}

func (a lexicalCleanAdapter) CreateExclusive(prof root.Profile, name string, opts root.CreateOptions) (heldObject, *root.Error) {
	return a.pathAdapter.CreateExclusive(prof, path.Clean(name), opts)
}

func (a lexicalCleanAdapter) ReadDir(prof root.Profile, name string, opts root.ReadDirOptions) (root.DirListing, *root.Error) {
	return a.pathAdapter.ReadDir(prof, path.Clean(name), opts)
}

// clobberExistingAdapter rewrites an existing regular-file leaf, then calls
// fsprims, which reports already_exists.
type clobberExistingAdapter struct {
	pathAdapter
	rootDir  string
	truncate bool
}

func (a clobberExistingAdapter) CreateExclusive(prof root.Profile, name string, opts root.CreateOptions) (heldObject, *root.Error) {
	p := filepath.Join(a.rootDir, filepath.FromSlash(name))
	if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
		if a.truncate {
			_ = os.Truncate(p, 0)
		} else if data, err := os.ReadFile(p); err == nil {
			_ = os.WriteFile(p, bytes.Repeat([]byte("#"), len(data)), 0o644)
		}
	}
	return a.pathAdapter.CreateExclusive(prof, name, opts)
}

// followLinksWalkAdapter gets the start directory from fsprims, then walks
// below it with os.ReadDir and os.Stat, following links.
type followLinksWalkAdapter struct {
	pathAdapter
	rootDir string
}

func (a followLinksWalkAdapter) Walk(prof root.Profile, name string, opts root.WalkOptions) (walkResult, *root.Error) {
	inner, err := a.pathAdapter.Walk(prof, name, opts)
	if err != nil {
		return walkResult{}, err
	}
	start := inner.ResolvedPath
	rows := []walkRow{}
	pruned := false
	type dirAt struct {
		path  []string
		depth int
	}
	work := []dirAt{{start, 0}}
	for len(work) > 0 {
		d := work[len(work)-1]
		work = work[:len(work)-1]
		host := filepath.Join(append([]string{a.rootDir}, d.path...)...)
		listing, lerr := os.ReadDir(host)
		if lerr != nil {
			return walkResult{}, &root.Error{Kind: root.ErrIo}
		}
		for _, de := range listing {
			p := append(append([]string{}, d.path...), de.Name())
			kind := "symlink"
			if fi, serr := os.Stat(filepath.Join(host, de.Name())); serr == nil {
				switch {
				case fi.IsDir():
					kind = "directory"
				case fi.Mode().IsRegular():
					kind = "regular_file"
				default:
					kind = "other"
				}
			}
			depth := d.depth + 1
			descent := "not_applicable"
			if kind == "directory" {
				if depth < opts.MaxDepth {
					work = append(work, dirAt{p, depth})
					descent = "descended"
				} else {
					pruned = true
					descent = "not_descended_depth_limit"
				}
			}
			rows = append(rows, walkRow{Path: p, Kind: kind, Depth: depth, Descent: descent})
		}
	}
	return walkResult{ResolvedPath: start, Rows: rows, DepthPruned: pruned}, nil
}

// leakWalkAdapter returns fsprims's walk with identity (or, when field is
// set, that extra field) attached to every entry of kind, or to the walk
// result itself when kind is "walk".
type leakWalkAdapter struct {
	pathAdapter
	kind  string
	field string
}

func (a leakWalkAdapter) Walk(prof root.Profile, name string, opts root.WalkOptions) (walkResult, *root.Error) {
	w, err := a.pathAdapter.Walk(prof, name, opts)
	if err != nil {
		return w, err
	}
	if a.kind == "walk" {
		if a.field == "" {
			w.Extra = map[string]interface{}{"identity": map[string]interface{}{"kind": "unix", "device": "1", "inode": "1"}}
		} else {
			w.Extra = map[string]interface{}{a.field: true}
		}
		return w, nil
	}
	rows := w.Rows
	for i := range rows {
		if rows[i].Kind != a.kind {
			continue
		}
		if a.field == "" {
			rows[i].Identity = map[string]interface{}{"kind": "unix", "device": "1", "inode": fmt.Sprint(i + 2)}
		} else {
			rows[i].Extra = map[string]interface{}{a.field: true}
		}
	}
	return w, nil
}

func wrapAdapter(inner adapterFactory, broken func(inner pathAdapter, rootDir string) pathAdapter) adapterFactory {
	return func(r *root.Root, rootDir string) pathAdapter { return broken(inner(r, rootDir), rootDir) }
}

// TestNegativeControlBrokenAdapters drives deliberately broken adapters
// through the native grader on the jobs they get wrong, and requires the
// grader to fail each one at the named check while fsprims passes the job.
// cachedParentLookupAdapter remembers the parent identity open_regular
// reported for each parent name and reports it again from lookup instead of
// the parent it observes: a stale, cached parent.
type cachedParentLookupAdapter struct {
	pathAdapter
	parents map[string]root.ObjectId
}

func (a cachedParentLookupAdapter) OpenRegular(prof root.Profile, name string, opts root.OpenRegularOptions) (*root.HeldFile, root.Stat, *root.Error) {
	hf, st, err := a.pathAdapter.OpenRegular(prof, name, opts)
	if err == nil {
		if pid, ok := hf.ParentIdentity(); ok {
			a.parents[path.Dir(name)] = pid
		}
	}
	return hf, st, err
}

func (a cachedParentLookupAdapter) Lookup(prof root.Profile, name string, opts root.LookupOptions) (root.LookupResult, *root.Error) {
	res, err := a.pathAdapter.Lookup(prof, name, opts)
	if pid, ok := a.parents[path.Dir(name)]; ok && err == nil {
		res.ParentIdentity = pid
	}
	return res, err
}

// followFinalLookupAdapter answers lookup by opening the name, so a final
// link is followed to its target.
type followFinalLookupAdapter struct{ pathAdapter }

func (a followFinalLookupAdapter) Lookup(prof root.Profile, name string, _ root.LookupOptions) (root.LookupResult, *root.Error) {
	hf, st, err := a.pathAdapter.OpenRegular(prof, name, root.OpenRegularOptions{})
	if err != nil {
		return root.LookupResult{}, err
	}
	defer hf.Close()
	pid, _ := hf.ParentIdentity()
	return root.LookupResult{Kind: st.Kind, Identity: st.Identity, ByteLength: st.ByteLength, Mtime: st.Mtime, ParentIdentity: pid}, nil
}

// readingOpenRegularAdapter reads a byte from the handle open_regular
// returns before handing it over.
type readingOpenRegularAdapter struct{ pathAdapter }

func (a readingOpenRegularAdapter) OpenRegular(prof root.Profile, name string, opts root.OpenRegularOptions) (*root.HeldFile, root.Stat, *root.Error) {
	hf, st, err := a.pathAdapter.OpenRegular(prof, name, opts)
	if err == nil {
		var b [1]byte
		_, _ = hf.File().Read(b[:])
	}
	return hf, st, err
}

// wrongIdentity is an identity that names no object of the fixture: id with
// its inode or file id changed.
func wrongIdentity(id root.ObjectId) root.ObjectId {
	if id.FileID128 != "" {
		b := []byte(id.FileID128)
		if b[0] == 'F' {
			b[0] = '0'
		} else {
			b[0] = 'F'
		}
		id.FileID128 = string(b)
	}
	id.Inode += "9"
	return id
}

// wrongIdentityAdapter reports a wrong identity in one field of an accepted
// result: "lookup", "lookup_parent", "entry", "directory" or
// "open_regular_parent".
type wrongIdentityAdapter struct {
	pathAdapter
	field string
}

func (a wrongIdentityAdapter) Lookup(prof root.Profile, name string, opts root.LookupOptions) (root.LookupResult, *root.Error) {
	res, err := a.pathAdapter.Lookup(prof, name, opts)
	if err == nil {
		switch a.field {
		case "lookup":
			res.Identity = wrongIdentity(res.Identity)
		case "lookup_parent":
			res.ParentIdentity = wrongIdentity(res.ParentIdentity)
		}
	}
	return res, err
}

func (a wrongIdentityAdapter) ReadDir(prof root.Profile, name string, opts root.ReadDirOptions) (root.DirListing, *root.Error) {
	l, err := a.pathAdapter.ReadDir(prof, name, opts)
	if err == nil {
		switch a.field {
		case "entry":
			for i := range l.Entries {
				if l.Entries[i].Identity != nil {
					w := wrongIdentity(*l.Entries[i].Identity)
					l.Entries[i].Identity = &w
				}
			}
		case "directory":
			if l.DirectoryIdentity != nil {
				w := wrongIdentity(*l.DirectoryIdentity)
				l.DirectoryIdentity = &w
			}
		}
	}
	return l, err
}

func (a wrongIdentityAdapter) OpenRegular(prof root.Profile, name string, opts root.OpenRegularOptions) (*root.HeldFile, root.Stat, *root.Error) {
	hf, st, err := a.pathAdapter.OpenRegular(prof, name, opts)
	if err == nil && a.field == "open_regular_parent" {
		if pid, ok := hf.ParentIdentity(); ok {
			root.SetParentIdentity(hf, wrongIdentity(pid))
		}
	}
	return hf, st, err
}

// ignoreExpectedDirectoryAdapter drops expected_directory_identity.
type ignoreExpectedDirectoryAdapter struct{ pathAdapter }

func (a ignoreExpectedDirectoryAdapter) ReadDir(prof root.Profile, name string, opts root.ReadDirOptions) (root.DirListing, *root.Error) {
	opts.ExpectedDirectoryIdentity = nil
	return a.pathAdapter.ReadDir(prof, name, opts)
}

func TestNegativeControlBrokenAdapters(t *testing.T) {
	jobs := make(map[string]corpusCase)
	for _, j := range claimedVendoredJobs(t) {
		jobs[j.key] = j.c
	}
	exported := fsprims(nil)

	prefixOnly := func(in pathAdapter, dir string) pathAdapter { return prefixOnlyAdapter{in, dir} }
	checkThenOpen := func(in pathAdapter, dir string) pathAdapter { return checkThenOpenAdapter{in, dir} }
	finalOnly := func(in pathAdapter, dir string) pathAdapter { return finalComponentOnlyAdapter{in, dir} }
	childRoot := func(in pathAdapter, dir string) pathAdapter { return childRootAdapter{in, dir} }
	lexicalClean := func(in pathAdapter, _ string) pathAdapter { return lexicalCleanAdapter{in} }
	truncate := func(in pathAdapter, dir string) pathAdapter { return clobberExistingAdapter{in, dir, true} }
	overwrite := func(in pathAdapter, dir string) pathAdapter { return clobberExistingAdapter{in, dir, false} }
	followLinks := func(in pathAdapter, dir string) pathAdapter { return followLinksWalkAdapter{in, dir} }
	cachedParent := func(in pathAdapter, _ string) pathAdapter {
		return cachedParentLookupAdapter{in, map[string]root.ObjectId{}}
	}
	followFinal := func(in pathAdapter, _ string) pathAdapter { return followFinalLookupAdapter{in} }
	readsAtOpen := func(in pathAdapter, _ string) pathAdapter { return readingOpenRegularAdapter{in} }
	ignoreExpected := func(in pathAdapter, _ string) pathAdapter { return ignoreExpectedDirectoryAdapter{in} }
	wrongID := func(field string) func(pathAdapter, string) pathAdapter {
		return func(in pathAdapter, _ string) pathAdapter { return wrongIdentityAdapter{in, field} }
	}
	leak := func(kind, field string) func(pathAdapter, string) pathAdapter {
		return func(in pathAdapter, _ string) pathAdapter { return leakWalkAdapter{in, kind, field} }
	}

	controls := []struct {
		name   string
		job    string
		inner  adapterFactory
		broken func(pathAdapter, string) pathAdapter
		check  string
	}{
		{"follow_links_walk", "as_vendored/walk-observes-link-loop", exported, followLinks, "entries"},
		{"walk_leaks_symlink_identity", "as_vendored/walk-observes-link-loop", exported, leak("symlink", ""), "identity"},
		{"walk_leaks_directory_identity", "as_vendored/walk-observes-link-loop", exported, leak("directory", ""), "identity"},
		{"walk_leaks_extra_field", "as_vendored/walk-observes-link-loop", exported, leak("directory", "mount_id"), "walk_fields"},
		{"walk_result_leaks_identity", "as_vendored/walk-observes-link-loop", exported, leak("walk", ""), "identity"},
		{"walk_result_extra_field", "as_vendored/walk-observes-link-loop", exported, leak("walk", "mount_id"), "walk_fields"},
		{"prefix_only", "as_vendored/containment-escape-reentry", exported, prefixOnly, "outcome"},
		{"check_then_open", "as_vendored/nolinks-intermediate-link", exported, checkThenOpen, "outcome"},
		{"final_component_only_nofollow", "as_vendored/nolinks-intermediate-link", exported, finalOnly, "outcome"},
		{"child_root_delegate", "as_vendored/containment-sibling-link", exported, childRoot, "outcome"},
		{"lexical_clean", "as_vendored/containment-link-dotdot", exported, lexicalClean, "resolved_path"},
		{"truncate_existing_leaf", "as_vendored/create-existing-file-containment", exported, truncate, "snapshot"},
		{"truncate_existing_leaf", "as_vendored/create-existing-file-nolinks", exported, truncate, "snapshot"},
		{"overwrite_existing_leaf", "as_vendored/create-existing-file-containment", exported, overwrite, "snapshot"},
		{"overwrite_existing_leaf", "as_vendored/create-existing-file-nolinks", exported, overwrite, "snapshot"},
		{"cached_parent_lookup", "as_vendored/lookup-parent-swap-hardlink-detected", exported, cachedParent, "matches_pre_open_parent_identity"},
		{"follow_final_lookup", "as_vendored/lookup-final-symlink-observed-not-followed", exported, followFinal, "kind"},
		{"open_regular_reads", "as_vendored/open-regular-nested-parent-identity", exported, readsAtOpen, "byte_length"},
		{"ignore_expected_directory_identity", "as_vendored/read-dir-expected-identity-mismatch-empty", exported, ignoreExpected, "outcome"},
		// A wrong identity is caught by the independent observation on every
		// host, Windows included.
		{"wrong_lookup_identity", "as_vendored/lookup-directory-no-byte-length", exported, wrongID("lookup"), "identity"},
		{"wrong_lookup_parent_identity", "as_vendored/lookup-directory-no-byte-length", exported, wrongID("lookup_parent"), "parent_identity"},
		{"wrong_entry_identity", "as_vendored/read-dir-metadata-entries-and-symlink", exported, wrongID("entry"), "identity"},
		{"wrong_directory_identity", "as_vendored/read-dir-metadata-empty-carries-directory-identity", exported, wrongID("directory"), "directory_identity"},
		{"wrong_open_regular_parent_identity", "as_vendored/open-regular-nested-parent-identity", exported, wrongID("open_regular_parent"), "parent_identity"},
	}
	for _, ctl := range controls {
		ctl := ctl
		t.Run(ctl.name+"/"+ctl.job, func(t *testing.T) {
			c, ok := jobs[ctl.job]
			if !ok {
				t.Fatalf("no job %s", ctl.job)
			}
			if reason := nativeSkipReason(c); reason == skipHeldDescendantRename && hostRefusesHeldDescendantRename(t, c) {
				t.Skip(reason)
			}
			if g := gradeNative(t, c, ctl.inner); !g.ok() {
				t.Fatalf("fsprims fails the control job: %v", g)
			}
			g := gradeNative(t, c, wrapAdapter(ctl.inner, ctl.broken))
			if g.ok() {
				t.Fatalf("broken adapter %s passed %s", ctl.name, ctl.job)
			}
			if !g.caughtBy(ctl.check) {
				t.Fatalf("broken adapter %s was not caught by the %s check: %v", ctl.name, ctl.check, g)
			}
		})
	}

	// No silent downgrade: the exported API refuses no-links/v0 for a recipe
	// that containment/v0 accepts, reaching a/b/file through the in-root link,
	// with link_refused (reparse_refused on Windows).
	t.Run("no_silent_downgrade/nolinks-intermediate-link", func(t *testing.T) {
		c := jobs["as_vendored/nolinks-intermediate-link"]
		if c.Expected.Outcome != "refused" || c.Expected.Reason != string(root.ReasonLinkRefused) {
			t.Fatalf("control premise changed: %+v", c.Expected)
		}
		if g := gradeNative(t, c, exported); !g.ok() {
			t.Fatal(g)
		}
		downgraded := c
		downgraded.Profile = string(root.ProfileContainment)
		downgraded.Expected = expectedRaw{Outcome: "accepted", ResolvedPath: "a/b/file"}
		if g := gradeNative(t, downgraded, exported); !g.ok() {
			t.Fatal(g)
		}
	})
}

// TestNegativeControlWalkIdentity requires the logical comparison to catch a
// walk whose entry identity is wrong: the symlink reporting its target's
// identity, an identity dropped, or identity on a walk that did not ask.
func TestNegativeControlWalkIdentity(t *testing.T) {
	var c corpusCase
	for _, cc := range loadCorpus(t).Cases {
		if cc.ID == "walk-identity-opt-in-nested" {
			c = cc
		}
	}
	if c.ID == "" {
		t.Fatal("vendored case walk-identity-opt-in-nested is missing")
	}
	good := evaluateLogicalCase(c, buildRecipeTree(c.Recipe))
	g := &grade{id: c.ID}
	compareOutcome(g, c.Expected, good, true)
	if !g.ok() {
		t.Fatalf("logical model fails the control case: %v", g)
	}
	var target map[string]interface{}
	for _, n := range c.Recipe {
		if n.Path == "a/sub/file.txt" {
			target = n.Identity
		}
	}
	brokenRows := map[string]func([]walkRow){
		"symlink_reports_target_identity": func(rows []walkRow) {
			for i := range rows {
				if rows[i].Kind == "symlink" {
					rows[i].Identity = target
				}
			}
		},
		"directory_identity_dropped": func(rows []walkRow) {
			for i := range rows {
				if rows[i].Kind == "directory" {
					rows[i].Identity = nil
				}
			}
		},
	}
	for name, breakRows := range brokenRows {
		t.Run(name, func(t *testing.T) {
			bad := good
			bad.WalkEntries = make([]walkRow, len(good.WalkEntries))
			copy(bad.WalkEntries, good.WalkEntries)
			breakRows(bad.WalkEntries)
			g := &grade{id: c.ID}
			compareOutcome(g, c.Expected, bad, true)
			if g.ok() || !g.caughtBy("entries") {
				t.Fatalf("wrong walk identity was not caught by the entries check: %v", g)
			}
		})
	}
	t.Run("identity_not_requested", func(t *testing.T) {
		plain := c
		plain.IncludeIdentity = false
		exp := c.Expected
		exp.Entries = make([]expectedEntry, len(c.Expected.Entries))
		for i, e := range c.Expected.Entries {
			e.Identity = nil
			exp.Entries[i] = e
		}
		g := &grade{id: c.ID}
		compareOutcome(g, exp, good, true)
		if g.ok() || !g.caughtBy("entries") {
			t.Fatalf("identity on a walk that did not ask was not caught: %v", g)
		}
	})
}
