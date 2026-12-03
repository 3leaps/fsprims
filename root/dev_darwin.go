// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build darwin

package root

import "syscall"

// deviceNumber widens st_dev without sign extension (int32 on darwin).
func deviceNumber(st *syscall.Stat_t) uint64 { return uint64(uint32(st.Dev)) }
