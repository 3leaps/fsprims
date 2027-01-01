// SPDX-License-Identifier: MIT OR Apache-2.0

// Package go_consumer is intentionally outside root. It is a representative
// external import compiled by the repository-wide Go test command.
package go_consumer

import (
	"io"

	"github.com/3leaps/fsprims/root"
)

var (
	_ = root.SupportedProfiles
	_ = root.OpenRoot
	_ = root.OpenRootWith
	_ = root.AdmittedComponents
	_ = root.IsRootedSpelling
	_ = root.IsWindowsReservedDevice
	_ = root.NewBoundedReader
	_ = root.SameObject
	_ = root.SameObjectWith

	_ error     = (*root.Error)(nil)
	_ io.Reader = (*root.BoundedReader)(nil)

	_ = (*root.Root).OpenRead
	_ = (*root.Root).OpenReadWith
	_ = (*root.Root).OpenRegular
	_ = (*root.Root).OpenRegularWith
	_ = (*root.Root).Lookup
	_ = (*root.Root).LookupWith
	_ = (*root.Root).ReadDir
	_ = (*root.Root).ReadDirWith
	_ = (*root.Root).ReadDirListing
	_ = (*root.Root).CreateExclusive
	_ = (*root.Root).CreateExclusiveWith
	_ = (*root.Root).Walk
	_ = (*root.Root).WalkWith
	_ = (*root.Root).Close
	_ = (*root.HeldFile).File
	_ = (*root.HeldFile).BoundedReader
	_ = (*root.HeldFile).Close
)
