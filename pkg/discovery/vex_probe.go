// SPDX-FileCopyrightText: Copyright 2023 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"github.com/openvex/go-vex/pkg/vex"
	purl "github.com/package-url/packageurl-go"
	"github.com/policylabs/attestation"

	"github.com/openvex/discovery/pkg/discovery/options"
)

// VexProbe abstracts a backend driver. The main goal of a probe is to
// capture the logic to find vex documents from software identifiers and
// other references.
//
// The initial version of the VexProbe interface exposes a FindDocumentsFromPurl()
// method that takes an options struct and a Package URL. The VEX probe captures
// the logic to find VEX data for the purl type.
type VexProbe interface {
	FindDocumentsFromPurl(options.Options, purl.PackageURL) ([]*vex.VEX, error)
	SetOptions(options.Options)
}

// SubjectProbe is a VexProbe that can resolve a package URL to the subject
// it identifies: the coordinates where the package lives and its digests.
//
// When a probe implements it, the agent resolves the package URL only once
// and uses the subject to look for documents in the probe and in the
// repositories added to the agent.
type SubjectProbe interface {
	VexProbe
	ResolvePurl(options.Options, purl.PackageURL) (attestation.Subject, error)
	FindDocumentsFromSubject(options.Options, attestation.Subject) ([]*vex.VEX, error)
}
