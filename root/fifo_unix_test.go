// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build unix

package root_test

import "syscall"

func makeTestFIFO(path string) (bool, error) {
	return true, syscall.Mkfifo(path, 0o600)
}
