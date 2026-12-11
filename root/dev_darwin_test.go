// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build darwin

package root

import (
	"math"
	"testing"
)

func TestDarwinDeviceWidensUnsigned(t *testing.T) {
	for _, tc := range []struct {
		raw  int32
		want uint64
	}{{-1, 0xFFFFFFFF}, {math.MinInt32, 0x80000000}, {0x01000004, 0x01000004}} {
		if got := widenDarwinDev(tc.raw); got != tc.want {
			t.Fatalf("widenDarwinDev(%d) = %#x, want %#x", tc.raw, got, tc.want)
		}
	}
}
