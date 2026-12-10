// SPDX-FileCopyrightText: Copyright 2023 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"errors"
	"fmt"
	"sync"

	"github.com/openvex/go-vex/pkg/vex"
	purl "github.com/package-url/packageurl-go"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector"
	sapi "github.com/policylabs/signer/api/v1"

	"github.com/openvex/discovery/internal/attestations"
	"github.com/openvex/discovery/pkg/discovery/options"
)

//counterfeiter:generate . agentImplementation

type agentImplementation interface {
	ParsePurl(string) (*purl.PackageURL, error)
	GetPackageProbe(options.Options, *purl.PackageURL) (VexProbe, error)
	FindDocumentsFromPurl(options.Options, VexProbe, *purl.PackageURL) ([]*vex.VEX, error)
	ResolvePurl(options.Options, SubjectProbe, *purl.PackageURL) (attestation.Subject, error)
	FindDocumentsFromSubject(options.Options, SubjectProbe, attestation.Subject) ([]*vex.VEX, error)
	FindDocumentsInRepositories(options.Options, []attestation.Repository, attestation.Subject) ([]*vex.VEX, error)
	FindEnvelopesFromSubject(options.Options, EnvelopeProbe, attestation.Subject) ([]attestation.Envelope, error)
	FindEnvelopesInRepositories(options.Options, []attestation.Repository, attestation.Subject) ([]attestation.Envelope, error)
	VerifyEnvelopes(options.Options, []attestation.Envelope)
	TrustedEnvelopes(options.Options, []attestation.Envelope, []*sapi.Identity) []attestation.Envelope
	ExtractDocuments(options.Options, []attestation.Envelope) []*vex.VEX
	ParseSigner(string) (*sapi.Identity, error)
	RepositoryFromString(string) (attestation.Repository, error)
}

type defaultAgentImplementation struct{}

// ParsePurl checks if a purl is correctly formed
func (pi *defaultAgentImplementation) ParsePurl(purlString string) (*purl.PackageURL, error) {
	p, err := purl.FromString(purlString)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// GetPackageProbe returns a PackageProbe for the specified purl type
func (pi *defaultAgentImplementation) GetPackageProbe(opts options.Options, p *purl.PackageURL) (VexProbe, error) {
	if p, ok := probers[p.Type]; ok {
		p.SetOptions(opts)
		return p, nil
	}
	return nil, fmt.Errorf("purl type %s not supported", p.Type)
}

// FetchDocuments downloads all OpenVEX documents using the PackageProbe for
// the specified purl.
func (pi *defaultAgentImplementation) FindDocumentsFromPurl(opts options.Options, pkgProbe VexProbe, p *purl.PackageURL) ([]*vex.VEX, error) {
	docs, err := pkgProbe.FindDocumentsFromPurl(opts, *p)
	if err != nil {
		return nil, fmt.Errorf("looking for documents: %w", err)
	}
	return docs, nil
}

// ResolvePurl resolves a package URL to the subject it identifies.
func (pi *defaultAgentImplementation) ResolvePurl(opts options.Options, pkgProbe SubjectProbe, p *purl.PackageURL) (attestation.Subject, error) {
	subject, err := pkgProbe.ResolvePurl(opts, *p)
	if err != nil {
		return nil, fmt.Errorf("resolving package url: %w", err)
	}
	if subject == nil {
		return nil, errors.New("probe did not return a subject for the package url")
	}
	return subject, nil
}

// FindDocumentsFromSubject looks for documents about a subject in the
// locations a probe knows about.
func (pi *defaultAgentImplementation) FindDocumentsFromSubject(opts options.Options, pkgProbe SubjectProbe, subject attestation.Subject) ([]*vex.VEX, error) {
	docs, err := pkgProbe.FindDocumentsFromSubject(opts, subject)
	if err != nil {
		return nil, fmt.Errorf("looking for documents: %w", err)
	}
	return docs, nil
}

// FindDocumentsInRepositories looks for documents attested about a subject
// in a list of attestation repositories.
func (pi *defaultAgentImplementation) FindDocumentsInRepositories(opts options.Options, repos []attestation.Repository, subject attestation.Subject) ([]*vex.VEX, error) {
	docs, err := attestations.FetchBySubject(opts, repos, subject)
	if err != nil {
		return nil, fmt.Errorf("looking for documents in repositories: %w", err)
	}
	return docs, nil
}

// FindEnvelopesFromSubject looks for attestations about a subject in the
// locations a probe knows about.
func (pi *defaultAgentImplementation) FindEnvelopesFromSubject(opts options.Options, pkgProbe EnvelopeProbe, subject attestation.Subject) ([]attestation.Envelope, error) {
	envs, err := pkgProbe.FindEnvelopesFromSubject(opts, subject)
	if err != nil {
		return nil, fmt.Errorf("looking for attestations: %w", err)
	}
	return envs, nil
}

// FindEnvelopesInRepositories looks for the OpenVEX attestations about a
// subject in a list of attestation repositories.
func (pi *defaultAgentImplementation) FindEnvelopesInRepositories(opts options.Options, repos []attestation.Repository, subject attestation.Subject) ([]attestation.Envelope, error) {
	envs, err := attestations.FetchEnvelopesBySubject(opts, repos, subject)
	if err != nil {
		return nil, fmt.Errorf("looking for attestations in repositories: %w", err)
	}
	return envs, nil
}

// VerifyEnvelopes verifies the signatures of a list of envelopes.
func (pi *defaultAgentImplementation) VerifyEnvelopes(opts options.Options, envs []attestation.Envelope) {
	attestations.Verify(opts, envs)
}

// TrustedEnvelopes returns the envelopes signed by one of the identities.
func (pi *defaultAgentImplementation) TrustedEnvelopes(opts options.Options, envs []attestation.Envelope, signers []*sapi.Identity) []attestation.Envelope {
	return attestations.Trusted(opts, envs, signers)
}

// ExtractDocuments returns the OpenVEX documents in a list of envelopes.
func (pi *defaultAgentImplementation) ExtractDocuments(opts options.Options, envs []attestation.Envelope) []*vex.VEX {
	return attestations.Documents(opts, envs)
}

// ParseSigner builds a signer identity from an identity spec.
func (pi *defaultAgentImplementation) ParseSigner(spec string) (*sapi.Identity, error) {
	id, err := sapi.NewIdentityFromSpec(spec)
	if err != nil {
		return nil, fmt.Errorf("parsing identity: %w", err)
	}
	return id, nil
}

var (
	loadRepositoryTypes    sync.Once
	errLoadRepositoryTypes error
)

// RepositoryFromString builds an attestation repository from a collector
// init string, for example "github:org/repo".
func (pi *defaultAgentImplementation) RepositoryFromString(init string) (attestation.Repository, error) {
	loadRepositoryTypes.Do(func() {
		errLoadRepositoryTypes = collector.LoadDefaultRepositoryTypes()
	})
	if errLoadRepositoryTypes != nil {
		return nil, fmt.Errorf("loading repository types: %w", errLoadRepositoryTypes)
	}

	repo, err := collector.RepositoryFromString(init)
	if err != nil {
		return nil, fmt.Errorf("building repository: %w", err)
	}
	return repo, nil
}
