// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build darwin

package root

import "golang.org/x/sys/unix"

// deviceNumber widens st_dev without sign extension (int32 on darwin).
func deviceNumber(st *unix.Stat_t) uint64 { return widenDarwinDev(st.Dev) }

// widenDarwinDev widens a signed 32-bit darwin dev_t unsigned, so a high-bit
// device number is not sign-extended into the 64-bit identity.
func widenDarwinDev(raw int32) uint64 { return uint64(uint32(raw)) }

// mtimeOf is st_mtimespec, unrounded.
func mtimeOf(st *unix.Stat_t) Mtime { return normalizeMtime(st.Mtim.Sec, st.Mtim.Nsec) }
