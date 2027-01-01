// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"slices"
	"testing"
)

func TestPrivateFieldsAffectPublicStruct(t *testing.T) {
	for _, tc := range []struct{ extra, want string }{
		{"", "comparable=true unkeyed=true"},
		{"private int", "comparable=true unkeyed=false"},
		{"private []byte", "comparable=false unkeyed=false"},
	} {
		files := token.NewFileSet()
		source := "package fixture\ntype Options struct { Value int; " + tc.extra + " }"
		file, err := parser.ParseFile(files, "fixture.go", source, 0)
		if err != nil {
			t.Fatal(err)
		}
		pkg, err := new(types.Config).Check("fixture", files, []*ast.File{file}, nil)
		if err != nil {
			t.Fatal(err)
		}
		got := inventory(pkg)
		if !slices.Contains(got, "type Options struct "+tc.want) {
			t.Errorf("extra field %q: got %v, want %s", tc.extra, got, tc.want)
		}
	}
}
