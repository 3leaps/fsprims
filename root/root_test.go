// SPDX-License-Identifier: MIT OR Apache-2.0

package root_test

import (
	"bytes"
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
	Path        string  `json:"path"`
	Kind        string  `json:"kind"`
	Target      string  `json:"target,omitempty"`
	OutsideRoot bool    `json:"outside_root,omitempty"`
	ByteLength  *uint64 `json:"byte_length,omitempty"`
}

// length is the recipe's stated byte_length, 0 when the recipe omits it.
func (n recipeNode) length() uint64 {
	if n.ByteLength == nil {
		return 0
	}
	return *n.ByteLength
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

// gradeFailure is one failed grader check. check names the stage that caught
// it: outcome, category, reason, byte_length, mutation, entries, identity,
// same_object, resolved_path, preserves_nodes or snapshot.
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
	if logical && exp.ResolvedPath != "" && actual.ResolvedPath != exp.ResolvedPath {
		g.fail("resolved_path", "resolved_path = %q, want %q", actual.ResolvedPath, exp.ResolvedPath)
	}
	if exp.ByteLength != nil && (actual.ByteLength == nil || *actual.ByteLength != *exp.ByteLength) {
		g.fail("byte_length", "byte_length = %v, want %d", actual.ByteLength, *exp.ByteLength)
	}
	if exp.Mutation != "" && actual.Mutation != exp.Mutation {
		g.fail("mutation", "mutation = %q, want %q", actual.Mutation, exp.Mutation)
	}
	if exp.Entries != nil && !reflect.DeepEqual(sortedEntries(actual.Entries), sortedEntries(exp.Entries)) {
		g.fail("entries", "entries = %+v, want %+v (any order)", actual.Entries, exp.Entries)
	}
	if logical && exp.Identity != nil && !reflect.DeepEqual(actual.Identity, exp.Identity) {
		g.fail("identity", "identity = %+v, want %+v", actual.Identity, exp.Identity)
	}
	if exp.SameObject != nil && (actual.SameObject == nil || *actual.SameObject != *exp.SameObject) {
		g.fail("same_object", "same_object = %v, want %v", actual.SameObject, *exp.SameObject)
	}
}

func TestConformanceLogicalCorpus(t *testing.T) {
	corpus := loadCorpus(t)
	for _, c := range corpus.Cases {
		c := c
		if unclaimedOps[c.Operation] {
			continue
		}
		t.Run(c.ID, func(t *testing.T) {
			state := buildRecipeTree(c.Recipe)
			before := cloneTree(state)
			actual := evaluateLogicalCase(c, state)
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

// Reasons a job is not executed natively. These are the only native skips.
const (
	skipFaultInjection = "no post-create fault injection seam is reachable from integration tests"
	skipUnmappedRef    = "open_root takes a path; resolving a root_ref binding is the caller's, so an unmapped reference has no native form"
	skipFIFOWindows    = "Windows has no FIFOs"
	skipNULLinkTarget  = "a symbolic link target cannot contain NUL"
)

// nativeSkipReason is why c cannot be executed natively on this host, or "".
// A mount_boundary materializes as a plain directory and every no_xdev request
// is refused before resolution, so no_xdev and mount-boundary recipes run.
func nativeSkipReason(c corpusCase) string {
	if c.Runtime != nil && c.Runtime.FaultAfterCreate {
		return skipFaultInjection
	}
	if c.Operation == "open_root" {
		if _, ok := rootBinding(c); !ok {
			return skipUnmappedRef
		}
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
	"as_vendored/malformed-link-target":    skipNULLinkTarget,
	"as_vendored/create-unknown-mutation":  skipFaultInjection,
	"as_vendored/root-unmapped-reference":  skipUnmappedRef,
	"as_vendored/root-unmapped-no-xdev":    skipUnmappedRef,
	"as_vendored/root-unmapped-concurrent": skipUnmappedRef,
}

var expectedClaimSkips = map[string]map[string]string{
	"darwin": claimSkipsUnix,
	"linux":  claimSkipsUnix,
	"windows": {
		"as_vendored/malformed-link-target":    skipNULLinkTarget,
		"as_vendored/create-unknown-mutation":  skipFaultInjection,
		"as_vendored/root-unmapped-reference":  skipUnmappedRef,
		"as_vendored/root-unmapped-no-xdev":    skipUnmappedRef,
		"as_vendored/root-unmapped-concurrent": skipUnmappedRef,
		"as_vendored/fifo-root":                skipFIFOWindows,
		"as_vendored/fifo-leaf-containment":    skipFIFOWindows,
		"refused/fifo-component":               skipFIFOWindows,
		"refused/read-dir-observes-fifo":       skipFIFOWindows,
	},
}

// Expected native skip sets per OS for the no-links/v0 walker jobs.
var expectedWalkerSkips = map[string]map[string]string{
	"darwin": {},
	"linux":  {},
	"windows": {
		"walker/fifo-component":         skipFIFOWindows,
		"walker/read-dir-observes-fifo": skipFIFOWindows,
	},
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
	materializeAll(t, c.Recipe, func(n recipeNode) string {
		if tree[n.Path].OutsideRoot {
			return work
		}
		return rootDir
	})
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
	Identity() root.ObjectId
	Close() error
}

// pathAdapter performs the three path operations. The grader drives fsprims
// and the negative controls' broken adapters through this one interface.
type pathAdapter interface {
	OpenRead(prof root.Profile, name string, opts root.ReadOptions) ([]byte, heldObject, *root.Error)
	CreateExclusive(prof root.Profile, name string, opts root.CreateOptions) (heldObject, *root.Error)
	ReadDir(prof root.Profile, name string, opts root.ReadDirOptions) ([]root.DirEntry, *root.Error)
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

func (a fsprimsAdapter) ReadDir(prof root.Profile, name string, opts root.ReadDirOptions) ([]root.DirEntry, *root.Error) {
	if a.enabled == nil {
		return a.r.ReadDirWith(prof, name, opts)
	}
	return root.ReadDirWithEnabled(a.r, prof, name, opts, a.enabled)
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

// checkIdentityAt compares id with an independent lstat of hostPath where the
// host exposes one (Unix device and inode); see independentIdentity.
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
	before := snapshotTree(t, work)
	var actual evalOutcome
	r, err := root.OpenRootWith(targetFull, root.RootOptions{Capabilities: reqCaps, ExpectedIdentity: expID})
	if err != nil {
		actual = outcomeFromError(err)
	} else {
		actual = evalOutcome{Outcome: "accepted", ResolvedPath: binding.Path}
		if c.Expected.Outcome == "accepted" {
			if p, ok := expectedHostPath(g, ws, c.Expected); ok {
				checkIdentityAt(g, "resolved_path", p, r.Identity())
			}
		}
		_ = r.Close()
	}
	compareSnapshots(g, before, snapshotTree(t, work), nil)
	compareOutcome(g, c.Expected, actual, false)
}

type boundHandle struct {
	hf        *root.HeldFile
	recipeGen int
	live      bool
	hostPath  string
	object    map[string]interface{}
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
			hf := acquire(name)
			defer hf.Close()
			bound[h.Handle] = boundHandle{hf: hf, recipeGen: h.Generation, live: true,
				hostPath: filepath.Join(rootDir, filepath.FromSlash(name)), object: h.Object}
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
		if b.live && reqGen != b.recipeGen {
			return b.hf.LifetimeGeneration() + 999
		}
		return b.hf.LifetimeGeneration()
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
		st, err := b.hf.StatWith(gen(b, req.LifetimeGeneration), reqCaps)
		if err != nil {
			actual = outcomeFromError(err)
		} else {
			actual = evalOutcome{Outcome: "accepted", Identity: objectIDMap(st.Identity)}
			// The expected identity is the symbolic object bound to the handle;
			// natively it is the identity of the materialized object.
			if c.Expected.Identity != nil && !reflect.DeepEqual(c.Expected.Identity, b.object) {
				t.Fatalf("%s: expected identity is not the object bound to %s", c.ID, req.Handle)
			}
			if want := objectIDMap(b.hf.Identity()); !reflect.DeepEqual(actual.Identity, want) {
				g.fail("identity", "stat identity %v is not the held handle's identity %v", actual.Identity, want)
			}
			if want, ok, err := independentIdentity(b.hostPath); ok {
				if err != nil {
					g.fail("identity", "independent lstat: %v", err)
				} else if !reflect.DeepEqual(actual.Identity, objectIDMap(want)) {
					g.fail("identity", "stat identity %v is not the independent identity %v", actual.Identity, objectIDMap(want))
				}
			}
			checkSameFileAt(g, "identity", b.hostPath, b.hf)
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
			checkIdentityAt(g, "resolved_path", p, held.Identity())
		}
		_ = held.Close()

	case root.OpCreateExclusive:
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
			checkIdentityAt(g, "resolved_path", p, held.Identity())
		}
		_ = held.Close()

	case root.OpReadDir:
		maxEntries := root.MaxReadDirEntries
		if c.MaxEntries != nil {
			maxEntries = *c.MaxEntries
		}
		entries, err := ad.ReadDir(prof, c.Name, root.ReadDirOptions{MaxEntries: maxEntries, MaxSymlinkHops: maxHops, Capabilities: reqCaps})
		if err != nil {
			actual = outcomeFromError(err)
			break
		}
		actual = evalOutcome{Outcome: "accepted"}
		for _, e := range entries {
			actual.Entries = append(actual.Entries, expectedEntry{Name: e.Name, Kind: string(e.Kind)})
		}
		if p, ok := expectedHostPath(g, rootDir, exp); ok {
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
			if !reflect.DeepEqual(sortedEntries(actual.Entries), sortedEntries(want)) {
				g.fail("resolved_path", "listed %+v, but %s holds %+v", actual.Entries, exp.ResolvedPath, want)
			}
		}

	default:
		t.Fatalf("unhandled native op %q", c.Operation)
	}

	// Reads, listings and refusals leave the tree unchanged; an accepted create
	// adds exactly its file. unknown_mutation_outcome promises nothing.
	if !(actual.Outcome == "refused" && actual.Category == string(root.ErrUnknownMutationOutcome)) {
		compareSnapshots(g, before, snapshotTree(t, work), added)
	}
	compareOutcome(g, exp, actual, false)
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
	} `json:"trees"`
	Vendored []claimGrade `json:"vendored"`
}

// goProfiles is the profile claim for this tree: the Go entry under trees.
func (c claimsFile) goProfiles(t *testing.T) map[string]string {
	t.Helper()
	tree, ok := c.Trees["go"]
	if !ok || len(tree.Profiles) == 0 {
		t.Fatal("claims.json has no trees.go profile claim")
	}
	return tree.Profiles
}

// unclaimedOps are the operations the Go tree does not offer (claims.json
// operations, plus trees.go operations): their vendored cases are graded
// not_claimed for Go and neither modelled nor run.
var unclaimedOps = map[string]bool{"walk": true, "write_atomic_exclusive": true}

// checkUnclaimedOps requires unclaimedOps to be exactly the claim's unclaimed
// operations for the Go tree.
func (c claimsFile) checkUnclaimedOps(t *testing.T) {
	t.Helper()
	want := map[string]bool{}
	for op, status := range c.Operations {
		if status != "not_claimed" {
			t.Fatalf("claims operation %q = %q, want not_claimed", op, status)
		}
		want[op] = true
	}
	for op, status := range c.Trees["go"].Operations {
		if status != "not_claimed" {
			t.Fatalf("claims trees.go operation %q = %q, want not_claimed", op, status)
		}
		want[op] = true
	}
	if !reflect.DeepEqual(want, unclaimedOps) {
		t.Fatalf("Go unclaimed operations %v, claims.json says %v", unclaimedOps, want)
	}
}

type claimGrade struct {
	ID    string `json:"id"`
	Grade string `json:"grade"`
	// Go is this tree's grade where it differs from Grade (claims.json trees).
	Go string `json:"go,omitempty"`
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

func loadClaims(t *testing.T) claimsFile {
	t.Helper()
	var claims claimsFile
	loadConformanceJSON(t, "claims.json", &claims)
	if claims.Refusal.Outcome != "refused" || claims.Refusal.Category != string(root.ErrUnsupportedCapability) {
		t.Fatalf("claims refusal = %+v, want refused/unsupported_capability", claims.Refusal)
	}
	for capability, status := range claims.Capabilities {
		if capability != "no_xdev" || status != string(root.ErrUnsupportedCapability) {
			t.Fatalf("claims capability %q = %q; this runner grades only no_xdev unsupported_capability", capability, status)
		}
	}
	claims.checkUnclaimedOps(t)
	return claims
}

type claimedJob struct {
	key string // "<grade>/<case id>"
	c   corpusCase
}

// claimedVendoredJobs grades the vendored corpus under conformance/claims.json
// for the Go tree: the entry's go grade, where set, replaces its grade.
// as_vendored keeps the case; refused replaces the expectation with the
// claim's refusal.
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
		grade := g.Grade
		switch {
		case g.Go == "":
		case g.Go == "refused" && g.Grade == "as_vendored":
			grade = g.Go
		case g.Go == "not_claimed" && g.Grade != "not_claimed" && unclaimedOps[c.Operation]:
			grade = g.Go
		default:
			t.Fatalf("%s: go grade %q over %q is not a valid Go regrade", c.ID, g.Go, g.Grade)
		}
		switch grade {
		case "as_vendored":
			jobs = append(jobs, claimedJob{key: "as_vendored/" + c.ID, c: c})
		case "refused":
			refused := c
			refused.Expected = claims.Refusal
			jobs = append(jobs, claimedJob{key: "refused/" + c.ID, c: refused})
		case "not_claimed":
			if !unclaimedOps[c.Operation] {
				t.Fatalf("%s: not_claimed is only for an unclaimed operation", c.ID)
			}
		default:
			t.Fatalf("%s: unknown claim grade %q", c.ID, grade)
		}
	}
	return jobs
}

// walkerJobs are the vendored no-links/v0 path-operation cases as written,
// except that a request for a capability the claim refuses (no_xdev) expects
// the claim's refusal: the walker shares capability selection with the
// exported API.
func walkerJobs(t *testing.T) []claimedJob {
	t.Helper()
	claims := loadClaims(t)
	var jobs []claimedJob
	for _, c := range loadCorpus(t).Cases {
		if root.Profile(c.Profile) != root.ProfileNoLinks {
			continue
		}
		switch root.Operation(c.Operation) {
		case root.OpOpenRead, root.OpCreateExclusive, root.OpReadDir:
		default:
			continue
		}
		if c.Request != nil && c.Request.NoXdev {
			c.Expected = claims.Refusal
		}
		jobs = append(jobs, claimedJob{key: "walker/" + c.ID, c: c})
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
	var keys []string
	for _, j := range jobs {
		j := j
		keys = append(keys, j.key)
		reason := nativeSkipReason(j.c)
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
	assertExecutedSet(t, keys, skipped, ran, want)
}

func TestConformanceNativeMaterialized(t *testing.T) {
	runJobs(t, claimedVendoredJobs(t), fsprims(nil), expectedClaimSkips)
}

// TestRetainedNoLinksWalker grades the vendored no-links/v0 path-operation
// cases against the unexported implementations with every contract profile
// enabled. The exported API refuses no-links/v0; on Linux and macOS this
// grades the openat engine's no-links/v0 enforcement natively.
func TestRetainedNoLinksWalker(t *testing.T) {
	runJobs(t, walkerJobs(t), fsprims(root.AllContractProfiles), expectedWalkerSkips)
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

			// With no-links/v0 enabled, the same request is served.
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

// rawHeld is a plain file a broken adapter returns in place of a HeldFile.
type rawHeld struct{ f *os.File }

func (h rawHeld) File() *os.File { return h.f }
func (h rawHeld) Identity() root.ObjectId {
	id, _, _ := independentIdentity(h.f.Name())
	return id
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

func (a lexicalCleanAdapter) ReadDir(prof root.Profile, name string, opts root.ReadDirOptions) ([]root.DirEntry, *root.Error) {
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

func wrapAdapter(inner adapterFactory, broken func(inner pathAdapter, rootDir string) pathAdapter) adapterFactory {
	return func(r *root.Root, rootDir string) pathAdapter { return broken(inner(r, rootDir), rootDir) }
}

// TestNegativeControlBrokenAdapters drives deliberately broken adapters
// through the native grader on the jobs they get wrong, and requires the
// grader to fail each one at the named check while fsprims passes the job.
func TestNegativeControlBrokenAdapters(t *testing.T) {
	jobs := make(map[string]corpusCase)
	for _, j := range claimedVendoredJobs(t) {
		jobs[j.key] = j.c
	}
	for _, j := range walkerJobs(t) {
		jobs[j.key] = j.c
	}
	exported := fsprims(nil)
	walker := fsprims(root.AllContractProfiles)

	prefixOnly := func(in pathAdapter, dir string) pathAdapter { return prefixOnlyAdapter{in, dir} }
	checkThenOpen := func(in pathAdapter, dir string) pathAdapter { return checkThenOpenAdapter{in, dir} }
	finalOnly := func(in pathAdapter, dir string) pathAdapter { return finalComponentOnlyAdapter{in, dir} }
	childRoot := func(in pathAdapter, dir string) pathAdapter { return childRootAdapter{in, dir} }
	lexicalClean := func(in pathAdapter, _ string) pathAdapter { return lexicalCleanAdapter{in} }
	truncate := func(in pathAdapter, dir string) pathAdapter { return clobberExistingAdapter{in, dir, true} }
	overwrite := func(in pathAdapter, dir string) pathAdapter { return clobberExistingAdapter{in, dir, false} }

	controls := []struct {
		name   string
		job    string
		inner  adapterFactory
		broken func(pathAdapter, string) pathAdapter
		check  string
	}{
		{"prefix_only", "as_vendored/containment-escape-reentry", exported, prefixOnly, "outcome"},
		{"check_then_open", "walker/nolinks-intermediate-link", walker, checkThenOpen, "outcome"},
		{"check_then_open", "refused/nolinks-intermediate-link", exported, checkThenOpen, "outcome"},
		{"final_component_only_nofollow", "walker/nolinks-intermediate-link", walker, finalOnly, "outcome"},
		{"child_root_delegate", "as_vendored/containment-sibling-link", exported, childRoot, "outcome"},
		{"lexical_clean", "as_vendored/containment-link-dotdot", exported, lexicalClean, "resolved_path"},
		{"truncate_existing_leaf", "as_vendored/create-existing-file-containment", exported, truncate, "snapshot"},
		{"truncate_existing_leaf", "refused/create-existing-file-nolinks", exported, truncate, "snapshot"},
		{"overwrite_existing_leaf", "as_vendored/create-existing-file-containment", exported, overwrite, "snapshot"},
		{"overwrite_existing_leaf", "refused/create-existing-file-nolinks", exported, overwrite, "snapshot"},
	}
	for _, ctl := range controls {
		ctl := ctl
		t.Run(ctl.name+"/"+ctl.job, func(t *testing.T) {
			c, ok := jobs[ctl.job]
			if !ok {
				t.Fatalf("no job %s", ctl.job)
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
	// that containment/v0 accepts, reaching a/b/file through the in-root link.
	t.Run("no_silent_downgrade/nolinks-intermediate-link", func(t *testing.T) {
		c := jobs["refused/nolinks-intermediate-link"]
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
