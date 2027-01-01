// SPDX-License-Identifier: MIT OR Apache-2.0

// Command go prints a deterministic inventory of the public Go API.
//
// It reads the target-specific source selected by go list and type-checks it
// using that command's export data. The inventory deliberately records only
// exported declarations, fields and methods. A reviewed baseline therefore
// tracks source compatibility without coupling the guard to private layout.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

type packageInfo struct {
	Dir        string
	Export     string
	ImportPath string
	Name       string
	GoFiles    []string
}

func main() {
	packagePattern := flag.String("package", "./root", "Go package to inventory")
	goos := flag.String("goos", "", "target GOOS for go list")
	goarch := flag.String("goarch", "", "target GOARCH for go list")
	flag.Parse()

	info, exports, err := listPackage(*packagePattern, *goos, *goarch)
	if err != nil {
		fatal(err)
	}
	pkg, err := checkPackage(info, exports)
	if err != nil {
		fatal(err)
	}
	for _, line := range inventory(pkg) {
		if _, err := fmt.Println(line); err != nil {
			fatal(err)
		}
	}
}

func listPackage(pattern, goos, goarch string) (packageInfo, map[string]string, error) {
	env := os.Environ()
	if goos != "" {
		env = append(env, "GOOS="+goos)
	}
	if goarch != "" {
		env = append(env, "GOARCH="+goarch)
	}

	target, err := runGoList(env, "-json", pattern)
	if err != nil {
		return packageInfo{}, nil, err
	}
	var info packageInfo
	if err := json.Unmarshal(target, &info); err != nil {
		return packageInfo{}, nil, fmt.Errorf("parse go list target: %w", err)
	}
	if info.Dir == "" || info.ImportPath == "" || len(info.GoFiles) == 0 {
		return packageInfo{}, nil, fmt.Errorf("go list %s returned no buildable Go files", pattern)
	}

	output, err := runGoList(env, "-deps", "-export", "-json", pattern)
	if err != nil {
		return packageInfo{}, nil, err
	}
	exports := map[string]string{}
	decoder := json.NewDecoder(strings.NewReader(string(output)))
	for decoder.More() {
		var dependency packageInfo
		if err := decoder.Decode(&dependency); err != nil {
			return packageInfo{}, nil, fmt.Errorf("parse go list dependency: %w", err)
		}
		if dependency.ImportPath != "" && dependency.Export != "" {
			exports[dependency.ImportPath] = dependency.Export
		}
	}
	return info, exports, nil
}

func runGoList(env []string, arguments ...string) ([]byte, error) {
	cmd := exec.Command("go", append([]string{"list"}, arguments...)...)
	cmd.Env = env
	cmd.Stderr = os.Stderr
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go %s: %w", strings.Join(append([]string{"list"}, arguments...), " "), err)
	}
	return output, nil
}

func checkPackage(info packageInfo, exports map[string]string) (*types.Package, error) {
	fset := token.NewFileSet()
	files := make([]*ast.File, 0, len(info.GoFiles))
	for _, name := range info.GoFiles {
		file, err := parser.ParseFile(fset, filepath.Join(info.Dir, name), nil, 0)
		if err != nil {
			return nil, err
		}
		files = append(files, file)
	}
	lookup := func(path string) (io.ReadCloser, error) {
		archive, ok := exports[path]
		if !ok {
			return nil, fmt.Errorf("no export data for import %q", path)
		}
		return os.Open(archive)
	}
	configuration := types.Config{Importer: importer.ForCompiler(fset, "gc", lookup)}
	pkg, err := configuration.Check(info.ImportPath, fset, files, nil)
	if err != nil {
		return nil, fmt.Errorf("type-check %s: %w", info.ImportPath, err)
	}
	return pkg, nil
}

func inventory(pkg *types.Package) []string {
	qualifier := func(other *types.Package) string { return other.Path() }
	var lines []string
	for _, name := range pkg.Scope().Names() {
		object := pkg.Scope().Lookup(name)
		if !object.Exported() {
			continue
		}
		switch object := object.(type) {
		case *types.Const:
			lines = append(lines, fmt.Sprintf("const %s %s = %s", object.Name(), types.TypeString(object.Type(), qualifier), object.Val().ExactString()))
		case *types.Var:
			lines = append(lines, fmt.Sprintf("var %s %s", object.Name(), types.TypeString(object.Type(), qualifier)))
		case *types.Func:
			lines = append(lines, fmt.Sprintf("func %s %s", object.Name(), signatureText(object.Type().(*types.Signature), qualifier)))
		case *types.TypeName:
			lines = append(lines, typeInventory(object, qualifier)...)
		}
	}
	sort.Strings(lines)
	return append([]string{fmt.Sprintf("package %s %s", pkg.Path(), pkg.Name())}, lines...)
}

func typeInventory(object *types.TypeName, qualifier types.Qualifier) []string {
	prefix := "type"
	if object.IsAlias() {
		prefix = "alias"
	}
	name := object.Name()
	typeText := ""
	if object.IsAlias() {
		typeText = types.TypeString(types.Unalias(object.Type()), qualifier)
	}
	named, ok := object.Type().(*types.Named)
	if !ok {
		return []string{fmt.Sprintf("%s %s %s", prefix, name, typeText)}
	}
	parameters := typeParameters(named.TypeParams(), qualifier)
	switch underlying := named.Underlying().(type) {
	case *types.Struct:
		// Private fields can break equality, map keys and positional literals.
		unkeyed := true
		lines := []string{}
		for index := 0; index < underlying.NumFields(); index++ {
			field := underlying.Field(index)
			if !field.Exported() {
				unkeyed = false
				continue
			}
			kind := "field"
			if field.Embedded() {
				kind = "embedded"
			}
			lines = append(lines, fmt.Sprintf("%s %s.%04d %s %s tag=%q", kind, name, index, field.Name(), types.TypeString(field.Type(), qualifier), underlying.Tag(index)))
		}
		lines = append(lines, fmt.Sprintf("type %s struct%s comparable=%t unkeyed=%t", name, parameters, types.Comparable(named), unkeyed))
		return append(lines, namedMethods(named, qualifier)...)
	case *types.Interface:
		typeText = "interface" + parameters
		lines := []string{fmt.Sprintf("%s %s %s", prefix, name, typeText)}
		underlying.Complete()
		for index := 0; index < underlying.NumEmbeddeds(); index++ {
			lines = append(lines, fmt.Sprintf("embed %s %s", name, types.TypeString(underlying.EmbeddedType(index), qualifier)))
		}
		for index := 0; index < underlying.NumMethods(); index++ {
			method := underlying.Method(index)
			if method.Exported() {
				lines = append(lines, fmt.Sprintf("interface %s.%s %s", name, method.Name(), signatureText(method.Type().(*types.Signature), qualifier)))
			}
		}
		return append(lines, namedMethods(named, qualifier)...)
	default:
		typeText = types.TypeString(underlying, qualifier) + parameters
	}
	lines := []string{fmt.Sprintf("%s %s %s", prefix, name, typeText)}
	return append(lines, namedMethods(named, qualifier)...)
}

func typeParameters(parameters *types.TypeParamList, qualifier types.Qualifier) string {
	if parameters == nil || parameters.Len() == 0 {
		return ""
	}
	parts := make([]string, 0, parameters.Len())
	for index := 0; index < parameters.Len(); index++ {
		parameter := parameters.At(index)
		parts = append(parts, parameter.Obj().Name()+" "+types.TypeString(parameter.Constraint(), qualifier))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func namedMethods(named *types.Named, qualifier types.Qualifier) []string {
	var lines []string
	for index := 0; index < named.NumMethods(); index++ {
		method := named.Method(index)
		if !method.Exported() {
			continue
		}
		signature, ok := method.Type().(*types.Signature)
		if ok && signature.Recv() != nil {
			lines = append(lines, fmt.Sprintf("method %s.%s %s", types.TypeString(signature.Recv().Type(), qualifier), method.Name(), signatureText(signature, qualifier)))
		}
	}
	return lines
}

func signatureText(signature *types.Signature, qualifier types.Qualifier) string {
	return "func" + typeParameters(signature.TypeParams(), qualifier) + tupleText(signature.Params(), signature.Variadic(), qualifier) + tupleText(signature.Results(), false, qualifier)
}

func tupleText(tuple *types.Tuple, variadic bool, qualifier types.Qualifier) string {
	if tuple == nil || tuple.Len() == 0 {
		return "()"
	}
	parts := make([]string, 0, tuple.Len())
	for index := 0; index < tuple.Len(); index++ {
		part := types.TypeString(tuple.At(index).Type(), qualifier)
		if variadic && index == tuple.Len()-1 {
			part = "..." + strings.TrimPrefix(part, "[]")
		}
		parts = append(parts, part)
	}
	return "(" + strings.Join(parts, ", ") + ")"
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "api inventory:", err)
	os.Exit(1)
}
