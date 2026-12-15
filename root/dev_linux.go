// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package root

import "golang.org/x/sys/unix"

// deviceNumber widens st_dev to the wire width.
func deviceNumber(st *unix.Stat_t) uint64 { return uint64(st.Dev) }
