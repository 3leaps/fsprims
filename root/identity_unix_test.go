// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build unix

package root_test

import (
	"errors"
	"os"
	"runtime"
	"strconv"
	"syscall"

	"github.com/3leaps/fsprims/root"
)

// independentIdentity is the identity of the object at p from an lstat that
// does not go through fsprims: st_dev (unsigned) and st_ino. ok is true: Unix
// exposes device and inode on every graded host.
func independentIdentity(p string) (root.ObjectId, bool, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return root.ObjectId{}, true, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return root.ObjectId{}, true, errors.New("lstat returned no syscall.Stat_t")
	}
	dev := uint64(st.Dev)
	if runtime.GOOS == "darwin" {
		dev = uint64(uint32(st.Dev)) // st_dev is int32 on darwin
	}
	return root.ObjectId{
		Kind:   "unix",
		Device: strconv.FormatUint(dev, 10),
		Inode:  strconv.FormatUint(uint64(st.Ino), 10),
	}, true, nil
}
