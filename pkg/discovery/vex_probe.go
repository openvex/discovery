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

// EnvelopeProbe is a SubjectProbe that can return the attestations where it
// finds the documents about a subject, not only the documents.
//
// The agent uses it to return attestation envelopes, which carry the data
// about their signatures. A probe that does not implement it contributes
// nothing to the methods of the agent that return envelopes.
type EnvelopeProbe interface {
	SubjectProbe
	FindEnvelopesFromSubject(options.Options, attestation.Subject) ([]attestation.Envelope, error)
}
