// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build unix && !darwin

package root

import "syscall"

// deviceNumber widens st_dev to the wire width.
func deviceNumber(st *syscall.Stat_t) uint64 { return uint64(st.Dev) }
