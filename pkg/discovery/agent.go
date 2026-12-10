// SPDX-FileCopyrightText: Copyright 2023 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package discovery

//go:generate go run github.com/maxbrunsfeld/counterfeiter/v6 -generate

import (
	"errors"
	"fmt"
	"sync"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/openvex/go-vex/pkg/vex"
	purl "github.com/package-url/packageurl-go"
	"github.com/policylabs/attestation"
	sapi "github.com/policylabs/signer/api/v1"

	"github.com/openvex/discovery/internal/attestations"
	"github.com/openvex/discovery/pkg/discovery/options"
	"github.com/openvex/discovery/pkg/probers/oci"
)

var (
	regMtx  sync.RWMutex
	probers = map[string]VexProbe{}
)

func init() {
	RegisterBuiltInDrivers()
}

// RegisterBuiltInDrivers adds all the built in backend drivers to the
// VexProbers collection.
func RegisterBuiltInDrivers() {
	RegisterDriver(purl.TypeOCI, oci.New())
}

// RegisterDriver adds a new VexProbe to the drivers collection.
func RegisterDriver(purlType string, probe VexProbe) {
	regMtx.Lock()
	probers[purlType] = probe
	regMtx.Unlock()
}

// UnregisterDrivers removes all registered backend drivers from the probers
// collection. This is useful when you want to enable only specific drivers
// or register custom ones.
func UnregisterDrivers() {
	regMtx.Lock()
	probers = map[string]VexProbe{}
	regMtx.Unlock()
}

// Probe is the main object that inspects repositories and looks for security
// documents. To create a new Probe use the `NewProbe` function
type Agent struct {
	impl    agentImplementation
	Options options.Options

	// repositories are the attestation repositories where the agent looks
	// for documents by subject, in addition to the locations the probers
	// know about.
	repositories []attestation.Repository

	// signers are the identities trusted to sign the OpenVEX attestations.
	// When there are any, the agent only returns what one of them signed.
	signers []*sapi.Identity
}

// NewAgent creates a new discovery agent
func NewAgent() *Agent {
	return &Agent{
		impl:    &defaultAgentImplementation{},
		Options: options.Default,
	}
}

func (agent *Agent) SetImplementation(impl agentImplementation) {
	agent.impl = impl
}

// AddRepository adds attestation repositories to the agent. The agent looks
// in them for OpenVEX attestations about the artifacts it probes, querying
// them by the artifact digests.
func (agent *Agent) AddRepository(repos ...attestation.Repository) {
	agent.repositories = append(agent.repositories, repos...)
}

// AddRepositoryFromString adds an attestation repository to the agent built
// from a collector init string, for example "github:org/repo" to read from
// the GitHub attestations store of a repository.
func (agent *Agent) AddRepositoryFromString(init string) error {
	repo, err := agent.impl.RepositoryFromString(init)
	if err != nil {
		return fmt.Errorf("adding repository %q: %w", init, err)
	}
	agent.AddRepository(repo)
	return nil
}

// AddTrustedSigner adds identities to those the agent trusts to sign OpenVEX
// attestations.
//
// Once the agent has trusted signers it only returns the documents and the
// envelopes of the attestations one of them signed. The rest are dropped:
// those that are not signed, those with a signature that does not verify and
// those signed by someone else. Documents that do not come from an
// attestation, which cannot be verified, are dropped too.
//
// An agent with no trusted signers returns everything it finds.
func (agent *Agent) AddTrustedSigner(signers ...*sapi.Identity) {
	for _, id := range signers {
		if id != nil {
			agent.signers = append(agent.signers, id)
		}
	}
}

// AddTrustedSignerFromString adds a trusted signer to the agent from an
// identity spec, for example:
//
//	sigstore::https://accounts.google.com::someone@example.com
//	sigstore(regexp)::https://token\.actions\.githubusercontent\.com::https://github\.com/org/repo/.*
//
// See AddTrustedSigner for what trusting signers means.
func (agent *Agent) AddTrustedSignerFromString(spec string) error {
	id, err := agent.impl.ParseSigner(spec)
	if err != nil {
		return fmt.Errorf("adding trusted signer %q: %w", spec, err)
	}
	if id == nil {
		return fmt.Errorf("adding trusted signer %q: no identity in spec", spec)
	}
	agent.AddTrustedSigner(id)
	return nil
}

// warnUnverifiable logs that the documents of the probe of a purl type are
// left out, when the agent has trusted signers: the probe does not return
// the attestations needed to check who signed them.
func (agent *Agent) warnUnverifiable(purlType string) {
	if len(agent.signers) == 0 || agent.Options.Logger == nil {
		return
	}
	agent.Options.Logger.Warn(fmt.Sprintf(
		"ignoring the documents of the %s probe: it does not return attestations to check their signers", purlType,
	))
}

// trusted applies the trusted signers of the agent to a list of verified
// envelopes. Without trusted signers, all are returned.
func (agent *Agent) trusted(envs []attestation.Envelope) []attestation.Envelope {
	if len(agent.signers) == 0 {
		return envs
	}
	return agent.impl.TrustedEnvelopes(agent.Options, envs, agent.signers)
}

// ProbePURL examines an PackageURL and retrieves all the OpenVEX documents
// it can find by testing known locations of its identifiers and type.
//
// When the probe of the purl type supports it, the package URL is resolved
// only once to the coordinates and digest of the package. The digest is then
// used to look for documents in the repositories added to the agent.
//
// When the agent has trusted signers, only the documents in attestations one
// of them signed are returned, see AddTrustedSigner.
func (agent *Agent) ProbePurl(purlString string) ([]*vex.VEX, error) {
	// With trusted signers, the documents can only come from attestations
	if len(agent.signers) > 0 {
		envs, err := agent.ProbePurlEnvelopes(purlString)
		if err != nil {
			return nil, err
		}
		return attestations.Deduplicate(agent.impl.ExtractDocuments(agent.Options, envs)), nil
	}

	p, err := agent.impl.ParsePurl(purlString)
	if err != nil {
		return nil, fmt.Errorf("parsing purl: %w", err)
	}

	pkgProbe, err := agent.impl.GetPackageProbe(agent.Options, p)
	if err != nil {
		return nil, fmt.Errorf("getting package probe for purl type %s: %w", p.Type, err)
	}

	subjectProbe, ok := pkgProbe.(SubjectProbe)
	if !ok {
		// The probe cannot resolve the package to a digest, there is nothing
		// to query the added repositories with.
		docs, err := agent.impl.FindDocumentsFromPurl(agent.Options, pkgProbe, p)
		if err != nil {
			return nil, fmt.Errorf("fetching documents: %w", err)
		}
		return docs, nil
	}

	subject, err := agent.impl.ResolvePurl(agent.Options, subjectProbe, p)
	if err != nil {
		return nil, fmt.Errorf("fetching documents: %w", err)
	}

	docs, err := agent.impl.FindDocumentsFromSubject(agent.Options, subjectProbe, subject)
	if err != nil {
		return nil, fmt.Errorf("fetching documents: %w", err)
	}

	repoDocs, err := agent.impl.FindDocumentsInRepositories(agent.Options, agent.repositories, subject)
	if err != nil {
		return nil, fmt.Errorf("fetching documents: %w", err)
	}

	return attestations.Deduplicate(append(docs, repoDocs...)), nil
}

// ProbeSubject retrieves the OpenVEX documents attested about a subject from
// the repositories added to the agent. The subject is looked up by its
// digests.
//
// When the agent has trusted signers, only the documents in attestations one
// of them signed are returned, see AddTrustedSigner.
func (agent *Agent) ProbeSubject(subject attestation.Subject) ([]*vex.VEX, error) {
	if subject == nil || len(subject.GetDigest()) == 0 {
		return nil, errors.New("subject has no digests")
	}

	// With trusted signers, the attestations are verified first
	if len(agent.signers) > 0 {
		envs, err := agent.ProbeSubjectEnvelopes(subject)
		if err != nil {
			return nil, err
		}
		return attestations.Deduplicate(agent.impl.ExtractDocuments(agent.Options, envs)), nil
	}

	docs, err := agent.impl.FindDocumentsInRepositories(agent.Options, agent.repositories, subject)
	if err != nil {
		return nil, fmt.Errorf("fetching documents: %w", err)
	}
	return attestations.Deduplicate(docs), nil
}

// ProbeDigest retrieves the OpenVEX documents attested about an artifact from
// the repositories added to the agent. The artifact is identified by a digest,
// for example "sha256" and its hex encoded value.
func (agent *Agent) ProbeDigest(algorithm, value string) ([]*vex.VEX, error) {
	if algorithm == "" || value == "" {
		return nil, errors.New("digest algorithm and value are required")
	}
	return agent.ProbeSubject(&intoto.ResourceDescriptor{
		Digest: map[string]string{algorithm: value},
	})
}

// ProbePurlEnvelopes works as ProbePurl but returns the OpenVEX attestations
// found, not the documents in them.
//
// The signatures of the envelopes are verified before they are returned.
// When the agent has trusted signers, only the envelopes one of them signed
// are returned, see AddTrustedSigner. Without them, all the attestations
// found are returned, including those that are not signed or do not verify:
// check the verification of each envelope to know if it verified and which
// identities signed it. The envelopes are not deduplicated.
//
// The attestations come from the repositories added to the agent and from
// the probe of the purl type when it is an EnvelopeProbe. A probe that
// cannot resolve the package URL to a digest yields no envelopes.
func (agent *Agent) ProbePurlEnvelopes(purlString string) ([]attestation.Envelope, error) {
	p, err := agent.impl.ParsePurl(purlString)
	if err != nil {
		return nil, fmt.Errorf("parsing purl: %w", err)
	}

	pkgProbe, err := agent.impl.GetPackageProbe(agent.Options, p)
	if err != nil {
		return nil, fmt.Errorf("getting package probe for purl type %s: %w", p.Type, err)
	}

	subjectProbe, ok := pkgProbe.(SubjectProbe)
	if !ok {
		agent.warnUnverifiable(p.Type)
		return []attestation.Envelope{}, nil
	}

	subject, err := agent.impl.ResolvePurl(agent.Options, subjectProbe, p)
	if err != nil {
		return nil, fmt.Errorf("fetching attestations: %w", err)
	}

	var probeEnvs []attestation.Envelope
	if envelopeProbe, ok := pkgProbe.(EnvelopeProbe); ok {
		probeEnvs, err = agent.impl.FindEnvelopesFromSubject(agent.Options, envelopeProbe, subject)
		if err != nil {
			return nil, fmt.Errorf("fetching attestations: %w", err)
		}
	} else {
		agent.warnUnverifiable(p.Type)
	}

	repoEnvs, err := agent.impl.FindEnvelopesInRepositories(agent.Options, agent.repositories, subject)
	if err != nil {
		return nil, fmt.Errorf("fetching attestations: %w", err)
	}

	envs := make([]attestation.Envelope, 0, len(probeEnvs)+len(repoEnvs))
	envs = append(envs, probeEnvs...)
	envs = append(envs, repoEnvs...)

	agent.impl.VerifyEnvelopes(agent.Options, envs)
	return agent.trusted(envs), nil
}

// ProbeSubjectEnvelopes works as ProbeSubject but returns the OpenVEX
// attestations found, not the documents in them. See ProbePurlEnvelopes for
// the details about the envelopes returned.
func (agent *Agent) ProbeSubjectEnvelopes(subject attestation.Subject) ([]attestation.Envelope, error) {
	if subject == nil || len(subject.GetDigest()) == 0 {
		return nil, errors.New("subject has no digests")
	}

	envs, err := agent.impl.FindEnvelopesInRepositories(agent.Options, agent.repositories, subject)
	if err != nil {
		return nil, fmt.Errorf("fetching attestations: %w", err)
	}
	if envs == nil {
		envs = []attestation.Envelope{}
	}

	agent.impl.VerifyEnvelopes(agent.Options, envs)
	return agent.trusted(envs), nil
}

// ProbeDigestEnvelopes works as ProbeDigest but returns the OpenVEX
// attestations found, not the documents in them. See ProbePurlEnvelopes for
// the details about the envelopes returned.
func (agent *Agent) ProbeDigestEnvelopes(algorithm, value string) ([]attestation.Envelope, error) {
	if algorithm == "" || value == "" {
		return nil, errors.New("digest algorithm and value are required")
	}
	return agent.ProbeSubjectEnvelopes(&intoto.ResourceDescriptor{
		Digest: map[string]string{algorithm: value},
	})
}

// TODO(puerco): ProbeSBOM
