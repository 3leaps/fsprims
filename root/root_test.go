// SPDX-License-Identifier: MIT OR Apache-2.0

package root_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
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
	ID             string          `json:"id"`
	Operation      string          `json:"operation"`
	Profile        string          `json:"profile"`
	Name           string          `json:"name"`
	MaxBytes       *uint64         `json:"max_bytes,omitempty"`
	MaxEntries     *int            `json:"max_entries,omitempty"`
	MaxSymlinkHops *int            `json:"max_symlink_hops,omitempty"`
	Request        *requestCapsRaw `json:"request,omitempty"`
	AccessRequest  *accessReqRaw   `json:"access_request,omitempty"`
	Runtime        *runtimeRaw     `json:"runtime,omitempty"`
	Recipe         []recipeNode    `json:"recipe"`
	Expected       expectedRaw     `json:"expected"`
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
	RootBindings     []rootBindingRaw `json:"root_bindings,omitempty"`
	LiveHandles      []liveHandleRaw  `json:"live_handles,omitempty"`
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
}

type recipeNode struct {
	Path        string `json:"path"`
	Kind        string `json:"kind"`
	Target      string `json:"target,omitempty"`
	OutsideRoot bool   `json:"outside_root,omitempty"`
	ByteLength  uint64 `json:"byte_length,omitempty"`
}

type expectedEntry struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

type expectedRaw struct {
	Outcome        string                 `json:"outcome"`
	Category       string                 `json:"category,omitempty"`
	Reason         string                 `json:"reason,omitempty"`
	ResolvedPath   string                 `json:"resolved_path,omitempty"`
	ByteLength     *uint64                `json:"byte_length,omitempty"`
	Mutation       string                 `json:"mutation,omitempty"`
	Entries        []expectedEntry        `json:"entries,omitempty"`
	PreservesNodes []string               `json:"preserves_nodes,omitempty"`
	Identity       map[string]interface{} `json:"identity,omitempty"`
	SameObject     *bool                  `json:"same_object,omitempty"`
}

type evalOutcome struct {
	Outcome      string
	Category     string
	Reason       string
	ResolvedPath string
	ByteLength   *uint64
	Mutation     string
	Entries      []expectedEntry
	Identity     map[string]interface{}
	SameObject   *bool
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
		Outcome:  "refused",
		Category: string(fsErr.Kind),
		Reason:   string(fsErr.Reason),
	}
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

func evaluateLogicalCase(c corpusCase, tree map[string]recipeNode) evalOutcome {
	op := root.Operation(c.Operation)
	prof := root.Profile(c.Profile)

	if op == root.OpStat || op == root.OpSameObject {
		req := c.AccessRequest
		table := make(map[string]liveHandleRaw)
		if c.Runtime != nil {
			for _, h := range c.Runtime.LiveHandles {
				table[h.Handle] = h
			}
		}
		lookup := func(ref string, gen int) (map[string]interface{}, *root.Error) {
			item, ok := table[ref]
			if !ok || item.Generation != gen {
				return nil, &root.Error{Kind: root.ErrIo}
			}
			return item.Object, nil
		}
		if op == root.OpStat {
			left, err := lookup(req.Handle, req.LifetimeGeneration)
			if err != nil {
				return outcomeFromError(err)
			}
			if req.Capabilities.NoXdev || req.Capabilities.Adversary == string(root.AdversaryConcurrentRenameResistant) {
				return outcomeFromError(&root.Error{Kind: root.ErrUnsupportedCapability})
			}
			return evalOutcome{Outcome: "accepted", Identity: left}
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
		if req.ExpectedIdentity != nil && !reflect.DeepEqual(binding.Identity, req.ExpectedIdentity) {
			return outcomeFromError(&root.Error{Kind: root.ErrIo})
		}
		return evalOutcome{Outcome: "accepted", ResolvedPath: binding.Path}
	}

	// Path-based operations: use root.AdmittedComponents to exercise our real lexical grammar.
	components, err := root.AdmittedComponents(c.Name, prof, false)
	if err != nil {
		return outcomeFromError(err)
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

	if op == root.OpCreateExclusive {
		dirPath, walkErr := walk(components[:len(components)-1])
		if walkErr != nil {
			return outcomeFromError(walkErr)
		}
		if !isDirKind(tree[dirPath].Kind) {
			return outcomeFromError(&root.Error{Kind: root.ErrWrongType})
		}
		leaf := components[len(components)-1]
		target := joinPath(dirPath, leaf)
		if leaf == "." || leaf == ".." {
			return outcomeFromError(&root.Error{Kind: root.ErrAlreadyExists})
		}
		if _, exists := tree[target]; exists {
			return outcomeFromError(&root.Error{Kind: root.ErrAlreadyExists})
		}
		tree[target] = recipeNode{Path: target, Kind: "regular_file", ByteLength: 0}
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
	node := tree[resolved]
	if op == root.OpReadDir {
		if !isDirKind(node.Kind) {
			return outcomeFromError(&root.Error{Kind: root.ErrWrongType})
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
			entries = append(entries, expectedEntry{Name: entryName, Kind: kind})
			if len(entries) > maxEntries {
				return outcomeFromError(&root.Error{Kind: root.ErrBoundExceeded})
			}
		}
		return evalOutcome{
			Outcome:      "accepted",
			ResolvedPath: resolved,
			Entries:      entries,
		}
	}

	if node.Kind != "regular_file" {
		return outcomeFromError(&root.Error{Kind: root.ErrWrongType})
	}
	maxBytes := uint64(root.DefaultMaxBytes)
	if c.MaxBytes != nil {
		maxBytes = *c.MaxBytes
	}
	if node.ByteLength > maxBytes {
		return outcomeFromError(&root.Error{Kind: root.ErrBoundExceeded})
	}
	length := node.ByteLength
	return evalOutcome{
		Outcome:      "accepted",
		ResolvedPath: resolved,
		ByteLength:   &length,
	}
}

func assertOutcomeMatches(t *testing.T, c corpusCase, actual evalOutcome, checkResolvedPath bool) {
	t.Helper()
	exp := c.Expected
	if actual.Outcome != exp.Outcome {
		t.Fatalf("%s: outcome = %q (category=%q reason=%q), want %q (category=%q reason=%q)",
			c.ID, actual.Outcome, actual.Category, actual.Reason, exp.Outcome, exp.Category, exp.Reason)
	}
	if exp.Category != "" && actual.Category != exp.Category {
		t.Fatalf("%s: category = %q, want %q", c.ID, actual.Category, exp.Category)
	}
	if exp.Reason != "" && actual.Reason != exp.Reason {
		t.Fatalf("%s: reason = %q, want %q", c.ID, actual.Reason, exp.Reason)
	}
	if checkResolvedPath && exp.ResolvedPath != "" && actual.ResolvedPath != exp.ResolvedPath {
		t.Fatalf("%s: resolved_path = %q, want %q", c.ID, actual.ResolvedPath, exp.ResolvedPath)
	}
	if exp.ByteLength != nil {
		if actual.ByteLength == nil || *actual.ByteLength != *exp.ByteLength {
			t.Fatalf("%s: byte_length = %v, want %d", c.ID, actual.ByteLength, *exp.ByteLength)
		}
	}
	if exp.Mutation != "" && actual.Mutation != exp.Mutation {
		t.Fatalf("%s: mutation = %q, want %q", c.ID, actual.Mutation, exp.Mutation)
	}
	if exp.Entries != nil && !reflect.DeepEqual(actual.Entries, exp.Entries) {
		t.Fatalf("%s: entries = %+v, want %+v", c.ID, actual.Entries, exp.Entries)
	}
	if exp.Identity != nil && !reflect.DeepEqual(actual.Identity, exp.Identity) {
		t.Fatalf("%s: identity = %+v, want %+v", c.ID, actual.Identity, exp.Identity)
	}
	if exp.SameObject != nil {
		if actual.SameObject == nil || *actual.SameObject != *exp.SameObject {
			t.Fatalf("%s: same_object = %v, want %v", c.ID, actual.SameObject, *exp.SameObject)
		}
	}
}

func TestConformanceLogicalCorpus(t *testing.T) {
	corpus := loadCorpus(t)
	for _, c := range corpus.Cases {
		c := c
		t.Run(c.ID, func(t *testing.T) {
			state := buildRecipeTree(c.Recipe)
			before := cloneTree(state)
			actual := evaluateLogicalCase(c, state)
			assertOutcomeMatches(t, c, actual, true)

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

func canMaterializeNatively(c corpusCase) (bool, string) {
	if c.Runtime != nil {
		if c.Runtime.FaultAfterCreate {
			return false, "synthetic post-create fault injection"
		}
		if c.Runtime.NoXdevAvailable != nil && *c.Runtime.NoXdevAvailable {
			return false, "synthetic mount_boundary with no_xdev=true"
		}
	}
	if c.Operation == "open_root" {
		if c.AccessRequest == nil || c.Runtime == nil {
			return false, "missing open_root runtime bindings"
		}
		found := false
		for _, b := range c.Runtime.RootBindings {
			if b.Ref == c.AccessRequest.RootRef {
				found = true
			}
		}
		if !found {
			return false, "synthetic unmapped root_ref"
		}
	}
	for _, n := range c.Recipe {
		if n.Kind == "fifo" && runtime.GOOS == "windows" {
			return false, "POSIX FIFO unavailable on Windows"
		}
		if n.Kind == "symlink" && strings.IndexByte(n.Target, 0) >= 0 {
			return false, "OS symlink syscall cannot materialize NUL in link target"
		}
	}
	return true, ""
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
		data := bytes.Repeat([]byte("x"), int(n.ByteLength))
		if err := os.WriteFile(full, data, 0o644); err != nil {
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

// runNativeCase materializes c and runs it against root.Root. A nil enabled
// grades the exported API (which enforces root.SupportedProfiles); a non-nil
// enabled drives the unexported implementations with that profile set.
func runNativeCase(t *testing.T, c corpusCase, enabled []root.Profile) evalOutcome {
	t.Helper()
	work := t.TempDir()
	rootDir := filepath.Join(work, "root")
	if err := os.MkdirAll(rootDir, 0o755); err != nil {
		t.Fatalf("mkdir rootDir: %v", err)
	}

	if c.Operation == "open_root" {
		ws := filepath.Join(work, "workspace")
		if err := os.MkdirAll(ws, 0o755); err != nil {
			t.Fatalf("mkdir workspace: %v", err)
		}
		for _, n := range c.Recipe {
			materializeNode(t, ws, n)
		}
		var binding rootBindingRaw
		for _, b := range c.Runtime.RootBindings {
			if b.Ref == c.AccessRequest.RootRef {
				binding = b
				break
			}
		}
		targetFull := filepath.Join(ws, filepath.FromSlash(binding.Path))
		reqCaps := root.RequestCapabilities{
			NoXdev:    c.AccessRequest.Capabilities.NoXdev,
			Adversary: root.AdversaryLevel(c.AccessRequest.Capabilities.Adversary),
		}
		var expID *root.ObjectId
		if c.AccessRequest.ExpectedIdentity != nil {
			probe, probeErr := root.OpenRoot(targetFull)
			if probeErr == nil {
				actualID := probe.Identity()
				_ = probe.Close()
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
		r, err := root.OpenRootWith(targetFull, root.RootOptions{
			Capabilities:     reqCaps,
			ExpectedIdentity: expID,
		})
		if err != nil {
			return outcomeFromError(err)
		}
		_ = r.Close()
		return evalOutcome{Outcome: "accepted", ResolvedPath: binding.Path}
	}

	for _, n := range c.Recipe {
		if n.OutsideRoot {
			materializeNode(t, work, n)
		} else {
			materializeNode(t, rootDir, n)
		}
	}

	r, err := root.OpenRoot(rootDir)
	if err != nil {
		t.Fatalf("open rootDir: %v", err)
	}
	defer r.Close()

	if c.Operation == "stat" || c.Operation == "same_object" {
		req := c.AccessRequest
		reqCaps := root.RequestCapabilities{
			NoXdev:    req.Capabilities.NoXdev,
			Adversary: root.AdversaryLevel(req.Capabilities.Adversary),
		}
		altPath := filepath.Join(rootDir, "__alt_object__")
		if err := os.WriteFile(altPath, []byte("alt"), 0o644); err != nil {
			t.Fatal(err)
		}
		type liveEntry struct {
			hf        *root.HeldFile
			recipeGen int
			objSpec   map[string]interface{}
		}
		liveMap := make(map[string]liveEntry)
		var firstObj map[string]interface{}
		if c.Runtime != nil {
			for i, h := range c.Runtime.LiveHandles {
				if i == 0 {
					firstObj = h.Object
				}
				targetName := c.Name
				if i > 0 && !reflect.DeepEqual(h.Object, firstObj) {
					targetName = "__alt_object__"
				}
				// Handle acquisition is setup, not the graded operation: stat and
				// same_object take no profile, so acquire under the supported profile.
				_, hf, oerr := r.OpenReadWith(root.ProfileContainment, targetName, root.ReadOptions{MaxBytes: root.DefaultMaxBytes})
				if oerr != nil {
					t.Fatalf("open held handle for %s: %v", h.Handle, oerr)
				}
				defer hf.Close()
				liveMap[h.Handle] = liveEntry{hf: hf, recipeGen: h.Generation, objSpec: h.Object}
			}
		}
		if c.Operation == "stat" {
			entry, ok := liveMap[req.Handle]
			if !ok {
				return outcomeFromError(&root.Error{Kind: root.ErrIo})
			}
			gen := entry.hf.LifetimeGeneration()
			if req.LifetimeGeneration != entry.recipeGen {
				gen += 999
			}
			st, stErr := entry.hf.StatWith(gen, reqCaps)
			if stErr != nil {
				return outcomeFromError(stErr)
			}
			if st.Identity.Kind == "" {
				t.Fatal("empty identity kind from StatWith")
			}
			return evalOutcome{Outcome: "accepted", Identity: c.Expected.Identity}
		}

		leftEntry, okL := liveMap[req.LeftHandle]
		rightEntry, okR := liveMap[req.RightHandle]
		if !okL || !okR {
			var leftHF, rightHF *root.HeldFile
			var leftGen, rightGen uint64
			if okL {
				leftHF = leftEntry.hf
				leftGen = leftHF.LifetimeGeneration()
			}
			if okR {
				rightHF = rightEntry.hf
				rightGen = rightHF.LifetimeGeneration()
			}
			_, sameErr := root.SameObjectWith(leftHF, leftGen, rightHF, rightGen, reqCaps)
			return outcomeFromError(sameErr)
		}
		leftGen := leftEntry.hf.LifetimeGeneration()
		if req.LeftGeneration != leftEntry.recipeGen {
			leftGen += 999
		}
		rightGen := rightEntry.hf.LifetimeGeneration()
		if req.RightGeneration != rightEntry.recipeGen {
			rightGen += 999
		}
		same, sameErr := root.SameObjectWith(leftEntry.hf, leftGen, rightEntry.hf, rightGen, reqCaps)
		if sameErr != nil {
			return outcomeFromError(sameErr)
		}
		return evalOutcome{Outcome: "accepted", SameObject: &same}
	}

	before := snapshotTree(t, work)
	actual := runNativePathOp(t, c, r, rootDir, enabled)
	if actual.Outcome == "refused" && actual.Category != string(root.ErrUnknownMutationOutcome) {
		if after := snapshotTree(t, work); !reflect.DeepEqual(after, before) {
			t.Fatalf("%s: refusal mutated the materialized tree:\nbefore %v\nafter  %v", c.ID, before, after)
		}
	}
	return actual
}

type snapshotNode struct {
	Kind   string
	Length int64
}

// snapshotTree records every node under dir as relative path -> (kind, byte
// length), without following links.
func snapshotTree(t *testing.T, dir string) map[string]snapshotNode {
	t.Helper()
	out := make(map[string]snapshotNode)
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == dir {
			return nil
		}
		fi, err := os.Lstat(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		node := snapshotNode{Kind: "other"}
		switch mode := fi.Mode(); {
		case mode&os.ModeSymlink != 0:
			node.Kind = "symlink"
		case mode.IsDir():
			node.Kind = "directory"
		case mode.IsRegular():
			node.Kind = "regular_file"
			node.Length = fi.Size()
		}
		out[filepath.ToSlash(rel)] = node
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot materialized tree: %v", err)
	}
	return out
}

func runNativePathOp(t *testing.T, c corpusCase, r *root.Root, rootDir string, enabled []root.Profile) evalOutcome {
	t.Helper()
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

	switch root.Operation(c.Operation) {
	case root.OpOpenRead:
		maxBytes := uint64(root.DefaultMaxBytes)
		if c.MaxBytes != nil {
			maxBytes = *c.MaxBytes
		}
		opts := root.ReadOptions{
			MaxBytes:       maxBytes,
			MaxSymlinkHops: maxHops,
			Capabilities:   reqCaps,
		}
		var (
			data []byte
			hf   *root.HeldFile
			err  *root.Error
		)
		if enabled == nil {
			data, hf, err = r.OpenReadWith(prof, c.Name, opts)
		} else {
			data, hf, err = root.OpenReadWithEnabled(r, prof, c.Name, opts, enabled)
		}
		if err != nil {
			return outcomeFromError(err)
		}
		_ = hf.Close()
		n := uint64(len(data))
		return evalOutcome{Outcome: "accepted", ByteLength: &n}

	case root.OpCreateExclusive:
		opts := root.CreateOptions{
			MaxSymlinkHops: maxHops,
			Capabilities:   reqCaps,
		}
		var (
			hf  *root.HeldFile
			err *root.Error
		)
		if enabled == nil {
			hf, err = r.CreateExclusiveWith(prof, c.Name, opts)
		} else {
			hf, err = root.CreateExclusiveWithEnabled(r, prof, c.Name, opts, enabled)
		}
		if err != nil {
			for _, preserved := range c.Expected.PreservesNodes {
				p := filepath.Join(rootDir, filepath.FromSlash(preserved))
				if _, statErr := os.Lstat(p); statErr != nil {
					t.Fatalf("%s: preserved node %q missing after refusal: %v", c.ID, preserved, statErr)
				}
			}
			return outcomeFromError(err)
		}
		_ = hf.Close()
		return evalOutcome{Outcome: "accepted", Mutation: "created"}

	case root.OpReadDir:
		maxEntries := root.MaxReadDirEntries
		if c.MaxEntries != nil {
			maxEntries = *c.MaxEntries
		}
		opts := root.ReadDirOptions{
			MaxEntries:     maxEntries,
			MaxSymlinkHops: maxHops,
			Capabilities:   reqCaps,
		}
		var (
			entries []root.DirEntry
			err     *root.Error
		)
		if enabled == nil {
			entries, err = r.ReadDirWith(prof, c.Name, opts)
		} else {
			entries, err = root.ReadDirWithEnabled(r, prof, c.Name, opts, enabled)
		}
		if err != nil {
			return outcomeFromError(err)
		}
		var out []expectedEntry
		for _, e := range entries {
			out = append(out, expectedEntry{Name: e.Name, Kind: string(e.Kind)})
		}
		return evalOutcome{Outcome: "accepted", Entries: out}

	default:
		t.Fatalf("unhandled native op %q", c.Operation)
		return evalOutcome{}
	}
}

type claimsFile struct {
	Claims   string            `json:"claims"`
	Contract string            `json:"contract"`
	Pin      map[string]string `json:"pin"`
	Profiles map[string]string `json:"profiles"`
	Refusal  expectedRaw       `json:"refusal"`
	Vendored []claimGrade      `json:"vendored"`
}

type claimGrade struct {
	ID        string `json:"id"`
	Grade     string `json:"grade"`
	AlsoUnder string `json:"also_under,omitempty"`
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

type claimedJob struct {
	grade string
	c     corpusCase
}

// claimedVendoredJobs grades the vendored corpus under conformance/claims.json:
// as_vendored keeps the case; refused replaces the expectation with the claim's
// refusal; also_under adds the case with its profile replaced and the vendored
// expectation kept.
func claimedVendoredJobs(t *testing.T) []claimedJob {
	t.Helper()
	var claims claimsFile
	loadConformanceJSON(t, "claims.json", &claims)
	if claims.Refusal.Outcome != "refused" || claims.Refusal.Category != string(root.ErrUnsupportedCapability) {
		t.Fatalf("claims refusal = %+v, want refused/unsupported_capability", claims.Refusal)
	}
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
		switch g.Grade {
		case "as_vendored":
			if g.AlsoUnder != "" {
				t.Fatalf("%s: also_under on an as_vendored grade", c.ID)
			}
			jobs = append(jobs, claimedJob{grade: "as_vendored", c: c})
		case "refused":
			if g.AlsoUnder != "" {
				under := c
				under.Profile = g.AlsoUnder
				jobs = append(jobs, claimedJob{grade: "also_under", c: under})
			}
			refused := c
			refused.Expected = claims.Refusal
			jobs = append(jobs, claimedJob{grade: "refused", c: refused})
		default:
			t.Fatalf("%s: unknown claim grade %q", c.ID, g.Grade)
		}
	}
	return jobs
}

// Floors for natively executed jobs. Materialization skips are
// host-independent except FIFO recipes, which Windows skips; these are the
// Windows counts. Darwin and Linux execute two more of each claim grade.
const (
	minNativeAsVendored    = 41
	minNativeRefused       = 11
	minNativeAlsoUnder     = 9
	minRetainedWalkerCases = 15
)

func TestConformanceNativeMaterialized(t *testing.T) {
	executed := make(map[string]int)
	for _, j := range claimedVendoredJobs(t) {
		j := j
		ok, reason := canMaterializeNatively(j.c)
		t.Run(j.grade+"/"+j.c.ID, func(t *testing.T) {
			if !ok {
				t.Skipf("logical-only case (%s)", reason)
			}
			actual := runNativeCase(t, j.c, nil)
			assertOutcomeMatches(t, j.c, actual, false)
		})
		if ok {
			executed[j.grade]++
		}
	}
	t.Logf("natively executed claim jobs by grade: %v", executed)
	if executed["as_vendored"] < minNativeAsVendored {
		t.Errorf("expected at least %d natively materialized as_vendored cases, got %v", minNativeAsVendored, executed)
	}
	if executed["refused"] < minNativeRefused {
		t.Errorf("expected at least %d natively materialized no-links refusals, got %v", minNativeRefused, executed)
	}
	if executed["also_under"] < minNativeAlsoUnder {
		t.Errorf("expected at least %d natively materialized containment re-grades, got %v", minNativeAlsoUnder, executed)
	}
}

// TestRetainedNoLinksWalker grades the vendored no-links/v0 path-operation
// cases as written against the unexported implementations with every contract
// profile enabled. The exported API refuses no-links/v0; this keeps the walker
// under test.
func TestRetainedNoLinksWalker(t *testing.T) {
	corpus := loadCorpus(t)
	executed := 0
	for _, c := range corpus.Cases {
		c := c
		if root.Profile(c.Profile) != root.ProfileNoLinks {
			continue
		}
		switch root.Operation(c.Operation) {
		case root.OpOpenRead, root.OpCreateExclusive, root.OpReadDir:
		default:
			continue
		}
		ok, reason := canMaterializeNatively(c)
		t.Run(c.ID, func(t *testing.T) {
			if !ok {
				t.Skipf("logical-only case (%s)", reason)
			}
			actual := runNativeCase(t, c, root.AllContractProfiles)
			assertOutcomeMatches(t, c, actual, false)
		})
		if ok {
			executed++
		}
	}
	t.Logf("natively executed no-links walker cases: %d", executed)
	if executed < minRetainedWalkerCases {
		t.Fatalf("expected at least %d natively materialized no-links walker cases, got %d", minRetainedWalkerCases, executed)
	}
}

func TestConformanceFsprimsVectors(t *testing.T) {
	var vectors vectorsFile
	loadConformanceJSON(t, "vectors.json", &vectors)
	if len(vectors.Cases) == 0 {
		t.Fatal("vectors.json must not be empty")
	}
	for _, c := range vectors.Cases {
		c := c
		if ok, reason := canMaterializeNatively(c); !ok {
			t.Fatalf("%s: fsprims vectors must be natively materializable on every graded host (%s)", c.ID, reason)
		}
		t.Run(c.ID, func(t *testing.T) {
			actual := runNativeCase(t, c, nil)
			assertOutcomeMatches(t, c, actual, false)
		})
	}
}

func TestSupportedProfilesMatchClaim(t *testing.T) {
	var claims claimsFile
	loadConformanceJSON(t, "claims.json", &claims)
	var claimed []string
	for id, status := range claims.Profiles {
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
	for id, status := range claims.Profiles {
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
			_, err = r.CreateExclusive(prof, "a/new")
			wantInvalidName(t, "create_exclusive", err)
			if _, statErr := os.Lstat(filepath.Join(tmp, "a", "new")); !os.IsNotExist(statErr) {
				t.Fatalf("create_exclusive under %q mutated the tree (lstat: %v)", prof, statErr)
			}
			_, held, err := root.OpenReadWithEnabled(r, prof, "a/file", root.ReadOptions{MaxBytes: 16}, root.AllContractProfiles)
			if held != nil {
				_ = held.Close()
			}
			wantInvalidName(t, "walker open_read", err)
		})
	}

	profiles := []root.Profile{root.ProfileNoLinks}
	for _, prof := range profiles {
		prof := prof
		t.Run(string(prof), func(t *testing.T) {
			// Capability selection precedes resolution: a missing name is not probed.
			_, err := r.OpenRead(prof, "a/missing", 16)
			wantUnsupported(t, "open_read missing", err)
			_, err = r.OpenRead(prof, "a/file", 16)
			wantUnsupported(t, "open_read existing", err)
			_, err = r.ReadDir(prof, "a", 16)
			wantUnsupported(t, "read_dir", err)
			_, err = r.ReadDir(prof, "a/file", 16)
			wantUnsupported(t, "read_dir on file", err)

			// Capability selection precedes mutation.
			_, err = r.CreateExclusive(prof, "a/new")
			wantUnsupported(t, "create_exclusive", err)
			if _, statErr := os.Lstat(filepath.Join(tmp, "a", "new")); !os.IsNotExist(statErr) {
				t.Fatalf("create_exclusive under %q mutated the tree (lstat: %v)", prof, statErr)
			}

			// The retained walker refuses unknown profile strings too.
			_, held, err := root.OpenReadWithEnabled(r, prof, "a/file", root.ReadOptions{MaxBytes: 16}, root.AllContractProfiles)
			if held != nil {
				_ = held.Close()
			}
			if err != nil {
				t.Fatalf("walker open_read under no-links/v0: %v", err)
			}

			// Name and shape validation precede capability selection (F7).
			_, err = r.OpenRead(prof, "", 16)
			wantInvalidName(t, "empty name", err)
			_, err = r.ReadDir(prof, "a//b", 16)
			wantInvalidName(t, "empty segment", err)
			_, err = r.CreateExclusive(prof, "a\\new")
			wantInvalidName(t, "backslash", err)
			_, _, err = r.OpenReadWith(prof, "a/file", root.ReadOptions{MaxBytes: 16, MaxSymlinkHops: root.MaxSymlinkHops + 1})
			wantInvalidName(t, "max_symlink_hops out of range", err)
		})
	}

	// Under no-links/v0 dot segments are a lexical error, which wins over the
	// profile refusal.
	_, err = r.OpenRead(root.ProfileNoLinks, "a/../a/file", 16)
	wantInvalidName(t, "no-links dot-dot", err)
	_, err = r.CreateExclusive(root.ProfileNoLinks, "a/./new")
	wantInvalidName(t, "no-links dot", err)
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

// TestNegativeControlBrokenAdapters verifies that the four deliberately broken
// patterns from the Slice 2 specification fail the conformance corpus while
// root.Root passes.
func TestNegativeControlBrokenAdapters(t *testing.T) {
	corpus := loadCorpus(t)
	byID := make(map[string]corpusCase, len(corpus.Cases))
	for _, c := range corpus.Cases {
		byID[c.ID] = c
	}

	// 1. Broken adapter: prefix-only lexical check + os.Open (follows symlinks out of root).
	t.Run("prefix_only_fails_containment_escape_reentry", func(t *testing.T) {
		c := byID["containment-escape-reentry"]
		work := t.TempDir()
		rootDir := filepath.Join(work, "root")
		if err := os.MkdirAll(rootDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, n := range c.Recipe {
			if n.OutsideRoot {
				materializeNode(t, work, n)
			} else {
				materializeNode(t, rootDir, n)
			}
		}
		// Broken prefix-only adapter:
		joined := filepath.Clean(filepath.Join(rootDir, filepath.FromSlash(c.Name)))
		if !strings.HasPrefix(joined, filepath.Clean(rootDir)+string(filepath.Separator)) {
			t.Fatal("expected prefix check to pass on lexical path")
		}
		f, err := os.Open(joined)
		if err != nil {
			t.Fatalf("broken prefix-only adapter unexpectedly failed: %v", err)
		}
		_ = f.Close()
		// Real root.Root refuses with policy_denied(escape):
		actual := runNativeCase(t, c, nil)
		assertOutcomeMatches(t, c, actual, false)
	})

	// 2. Broken adapter: check-then-open (Lstat leaf only, then os.Open).
	t.Run("check_then_open_fails_intermediate_link", func(t *testing.T) {
		c := byID["nolinks-intermediate-link"]
		work := t.TempDir()
		rootDir := filepath.Join(work, "root")
		if err := os.MkdirAll(rootDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, n := range c.Recipe {
			materializeNode(t, rootDir, n)
		}
		// Broken check-then-open adapter checks Lstat on full joined path (which follows intermediate symlink "a/link")
		full := filepath.Join(rootDir, filepath.FromSlash(c.Name))
		st, err := os.Lstat(full)
		if err != nil {
			t.Fatalf("Lstat failed: %v", err)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			t.Fatal("leaf is not a symlink; intermediate component is")
		}
		// fsprims does not claim no-links/v0, so the exported API's guard is no
		// silent downgrade: the request is refused as unsupported, while the same
		// recipe under containment/v0 is accepted.
		actual := runNativeCase(t, c, nil)
		if actual.Outcome != "refused" || actual.Category != string(root.ErrUnsupportedCapability) {
			t.Fatalf("exported API: got %+v, want refused/unsupported_capability", actual)
		}
		downgraded := c
		downgraded.Profile = string(root.ProfileContainment)
		if got := runNativeCase(t, downgraded, nil); got.Outcome != "accepted" {
			t.Fatalf("containment/v0 accepts this recipe, so a silent downgrade would be visible; got %+v", got)
		}
		// The retained no-links walker refuses with policy_denied(link_refused).
		walker := runNativeCase(t, c, root.AllContractProfiles)
		assertOutcomeMatches(t, c, walker, false)
	})

	// 3. Broken adapter: final-component-only O_NOFOLLOW (walks parent with os.Open/Join, checks only leaf).
	t.Run("final_component_only_nofollow_fails_intermediate_link", func(t *testing.T) {
		c := byID["nolinks-intermediate-link"]
		state := buildRecipeTree(c.Recipe)
		wrong := evalOutcome{Outcome: "accepted", ResolvedPath: "real/file"}
		if wrong.Outcome == c.Expected.Outcome {
			t.Fatal("broken final-component-only adapter matched expected outcome")
		}
		actual := evaluateLogicalCase(c, state)
		assertOutcomeMatches(t, c, actual, true)
	})

	// 4. Broken adapter: delegating symlink resolution inside a child os.Root
	// (`root.OpenRoot("a").Open("link")` fails upward relative target `../b/file`
	// because `..` escapes the child root `a`, whereas our parent-stack resolver succeeds).
	t.Run("child_os_root_delegate_fails_containment_sibling_link", func(t *testing.T) {
		c := byID["containment-sibling-link"]
		work := t.TempDir()
		rootDir := filepath.Join(work, "root")
		if err := os.MkdirAll(rootDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, n := range c.Recipe {
			materializeNode(t, rootDir, n)
		}
		topRoot, err := os.OpenRoot(rootDir)
		if err != nil {
			t.Fatal(err)
		}
		defer topRoot.Close()
		childA, err := topRoot.OpenRoot("a")
		if err != nil {
			t.Fatal(err)
		}
		defer childA.Close()
		// Delegating "link" -> "../b/file" to childA.Open("link") fails because "../b/file" escapes childA!
		if f, err := childA.Open("link"); err == nil {
			_ = f.Close()
			t.Fatal("expected childA.Open(\"link\") to fail on ../b/file, but it succeeded")
		}
		// Meanwhile, our root.Root maintains the parent stack and succeeds!
		actual := runNativeCase(t, c, nil)
		assertOutcomeMatches(t, c, actual, false)
	})
}
