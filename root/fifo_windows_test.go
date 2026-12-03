// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build windows

package root_test

func makeTestFIFO(_ string) (bool, error) {
	return false, nil
}
