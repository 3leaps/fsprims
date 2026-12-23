// SPDX-License-Identifier: MIT OR Apache-2.0

package root_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/3leaps/fsprims/root"
)

// roundTrip marshals v, decodes the result into a fresh value of the same
// type and requires it to equal v.
func roundTrip[T any](t *testing.T, v T) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %+v: %v", v, err)
	}
	var got T
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", data, err)
	}
	if !reflect.DeepEqual(got, v) {
		t.Fatalf("round trip of %s: got %+v, want %+v", data, got, v)
	}
	return string(data)
}

func TestResultJSONRoundTrips(t *testing.T) {
	id := root.ObjectId{Kind: "unix", Device: "1", Inode: "2"}
	pid := root.ObjectId{Kind: "unix", Device: "1", Inode: "3"}
	mtime := root.Mtime{Seconds: -5, Nanoseconds: 7}
	n := uint64(42)

	if out := roundTrip(t, root.Stat{Kind: root.KindRegularFile, Identity: id, ByteLength: 42, Mtime: mtime}); !strings.Contains(out, `"byte_length":42`) {
		t.Fatalf("regular-file Stat omits byte_length: %s", out)
	}
	if out := roundTrip(t, root.Stat{Kind: root.KindRegularFile, Identity: id, Mtime: mtime}); !strings.Contains(out, `"byte_length":0`) {
		t.Fatalf("empty regular-file Stat omits byte_length: %s", out)
	}
	if out := roundTrip(t, root.Stat{Kind: root.KindDirectory, Identity: id, Mtime: mtime}); strings.Contains(out, "byte_length") {
		t.Fatalf("directory Stat writes byte_length: %s", out)
	}

	roundTrip(t, root.LookupResult{Kind: root.KindRegularFile, Identity: id, ByteLength: 42, Mtime: mtime, ParentIdentity: pid})
	roundTrip(t, root.LookupResult{Kind: root.KindSymlink, Identity: id, Mtime: mtime, ParentIdentity: pid})

	roundTrip(t, root.DirEntry{Name: "f", Kind: root.KindRegularFile, Identity: &id, Mtime: &mtime, ByteLength: &n})
	roundTrip(t, root.DirEntry{Name: "d", Kind: root.KindDirectory})
}
