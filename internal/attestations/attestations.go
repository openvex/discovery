// SPDX-FileCopyrightText: Copyright 2026 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

// Package attestations reads OpenVEX documents from the attestations found
// in collector repositories.
package attestations

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/openvex/go-vex/pkg/attestation"
	"github.com/openvex/go-vex/pkg/vex"
	cattestation "github.com/policylabs/attestation"
	"github.com/policylabs/collector"
	"github.com/policylabs/collector/filters"
	sapi "github.com/policylabs/signer/api/v1"

	"github.com/openvex/discovery/pkg/discovery/options"
)

// PredicateTypes are the predicate types of OpenVEX attestations: the ones
// go-vex takes as OpenVEX.
var PredicateTypes = attestation.PredicateTypes

// Context returns the context in the options set or a new background context
// if none is defined.
func Context(opts options.Options) context.Context {
	if opts.Context != nil {
		return opts.Context
	}
	return context.Background()
}

// FetchAll returns the OpenVEX documents in all the attestations of a list of
// repositories. The repositories are expected to hold the attestations of a
// single artifact, they are not filtered by subject.
func FetchAll(opts options.Options, repos []cattestation.Repository) ([]*vex.VEX, error) {
	envs, err := FetchAllEnvelopes(opts, repos)
	if err != nil {
		return nil, err
	}
	return Documents(opts, envs), nil
}

// FetchAllEnvelopes returns all the OpenVEX attestations of a list of
// repositories. The repositories are expected to hold the attestations of a
// single artifact, they are not filtered by subject.
func FetchAllEnvelopes(opts options.Options, repos []cattestation.Repository) ([]cattestation.Envelope, error) {
	agent, err := newAgent(repos)
	if agent == nil || err != nil {
		return nil, err
	}

	envs, err := agent.FetchAttestationsByPredicateType(Context(opts), PredicateTypes)
	if err != nil {
		return nil, fmt.Errorf("fetching attestations: %w", err)
	}
	return envs, nil
}

// FetchBySubject returns the OpenVEX documents attested about a subject in a
// list of repositories.
func FetchBySubject(opts options.Options, repos []cattestation.Repository, subject cattestation.Subject) ([]*vex.VEX, error) {
	envs, err := FetchEnvelopesBySubject(opts, repos, subject)
	if err != nil {
		return nil, err
	}
	return Documents(opts, envs), nil
}

// FetchEnvelopesBySubject returns the OpenVEX attestations about a subject
// in a list of repositories.
func FetchEnvelopesBySubject(opts options.Options, repos []cattestation.Repository, subject cattestation.Subject) ([]cattestation.Envelope, error) {
	if subject == nil || len(subject.GetDigest()) == 0 {
		return nil, errors.New("subject has no digests to look for")
	}

	agent, err := newAgent(repos)
	if agent == nil || err != nil {
		return nil, err
	}

	types := map[cattestation.PredicateType]struct{}{}
	for _, t := range PredicateTypes {
		types[t] = struct{}{}
	}
	query := cattestation.NewQuery().WithFilter(&filters.PredicateTypeMatcher{PredicateTypes: types})

	envs, err := agent.FetchAttestationsBySubject(
		Context(opts), []cattestation.Subject{subject}, collector.WithQuery(query),
	)
	if err != nil {
		return nil, fmt.Errorf("fetching attestations: %w", err)
	}
	return envs, nil
}

// Verify verifies the signatures of a list of envelopes. An envelope that
// does not verify stays in the list: after the call, the verification of
// each envelope tells if it verified and the identities that signed it. An
// unsigned envelope has no verification.
func Verify(opts options.Options, envs []cattestation.Envelope) {
	ctx := Context(opts)
	for i, env := range envs {
		if env == nil {
			continue
		}
		if err := env.Verify(); err != nil && opts.Logger != nil {
			opts.Logger.DebugContext(
				ctx, fmt.Sprintf("openvex attestation #%d did not verify: %v", i, err),
			)
		}
	}
}

// Trusted returns the envelopes of a list signed by one of the identities
// passed. The rest are dropped: those that are not signed, those with a
// signature that did not verify and those signed by someone else.
//
// The envelopes are expected to be verified already, see Verify. With no
// identities, nothing is trusted and nothing is returned.
func Trusted(opts options.Options, envs []cattestation.Envelope, signers []*sapi.Identity) []cattestation.Envelope {
	ctx := Context(opts)
	debug := func(i int, reason string) {
		if opts.Logger != nil {
			opts.Logger.DebugContext(ctx, fmt.Sprintf("ignoring openvex attestation #%d: %s", i, reason))
		}
	}

	trusted := make([]cattestation.Envelope, 0, len(envs))
	for i, env := range envs {
		if env == nil {
			continue
		}
		verification := env.GetVerification()
		if verification == nil || !verification.GetVerified() {
			debug(i, "it has no valid signature")
			continue
		}

		matched := false
		for _, id := range signers {
			if id != nil && verification.MatchesIdentity(id) {
				matched = true
				break
			}
		}
		if !matched {
			debug(i, "signed by "+signerNames(verification))
			continue
		}
		trusted = append(trusted, env)
	}

	if dropped := len(envs) - len(trusted); dropped > 0 && opts.Logger != nil {
		opts.Logger.InfoContext(ctx, fmt.Sprintf(
			"ignored %d of %d openvex attestations: not signed by a trusted identity", dropped, len(envs),
		))
	}
	return trusted
}

// signerNames returns the signers of a verified attestation, to log them
func signerNames(verification cattestation.Verification) string {
	v, ok := verification.(*sapi.Verification)
	if !ok {
		return "an untrusted identity"
	}
	names := []string{}
	for _, id := range v.GetSignature().GetIdentities() {
		names = append(names, id.Principal())
	}
	if len(names) == 0 {
		return "an untrusted identity"
	}
	return strings.Join(names, ", ") + ", not a trusted signer"
}

// Deduplicate returns the list of documents without those that are repeated,
// keeping the order of the list.
func Deduplicate(docs []*vex.VEX) []*vex.VEX {
	seen := map[[sha256.Size]byte]struct{}{}
	ret := make([]*vex.VEX, 0, len(docs))
	for _, doc := range docs {
		if doc == nil {
			continue
		}
		// Documents that cannot be compared are kept
		if data, err := json.Marshal(doc); err == nil {
			sum := sha256.Sum256(data)
			if _, ok := seen[sum]; ok {
				continue
			}
			seen[sum] = struct{}{}
		}
		ret = append(ret, doc)
	}
	return ret
}

// newAgent returns a collector agent reading from a list of repositories or
// nil if the list is empty.
func newAgent(repos []cattestation.Repository) (*collector.Agent, error) {
	if len(repos) == 0 {
		return nil, nil
	}

	initFuncs := make([]collector.InitFunction, 0, len(repos))
	for _, repo := range repos {
		initFuncs = append(initFuncs, collector.WithRepository(repo))
	}
	agent, err := collector.New(initFuncs...)
	if err != nil {
		return nil, fmt.Errorf("creating collector agent: %w", err)
	}
	return agent, nil
}

// Documents extracts the OpenVEX documents from a list of envelopes. The
// envelopes that cannot be parsed are ignored.
func Documents(opts options.Options, envs []cattestation.Envelope) []*vex.VEX {
	ctx := Context(opts)
	if opts.Logger != nil {
		opts.Logger.DebugContext(ctx, fmt.Sprintf("found %d OpenVEX attestations", len(envs)))
	}

	docs := []*vex.VEX{}
	for i, env := range envs {
		doc, err := fromEnvelope(env)
		if err != nil {
			if opts.Logger != nil {
				opts.Logger.WarnContext(
					ctx, fmt.Sprintf("error parsing openvex attestation #%d, ignoring: %v", i, err),
				)
			}
			continue
		}
		if doc != nil {
			docs = append(docs, doc)
		}
	}
	return docs
}

// fromEnvelope returns the OpenVEX document in an attestation envelope or
// nil if the envelope does not contain an OpenVEX predicate.
func fromEnvelope(env cattestation.Envelope) (*vex.VEX, error) {
	statement := env.GetStatement()
	if statement == nil {
		return nil, nil
	}

	predicate := statement.GetPredicate()
	if predicate == nil || !slices.Contains(PredicateTypes, predicate.GetType()) {
		return nil, nil
	}

	switch doc := predicate.GetParsed().(type) {
	case *vex.VEX:
		return doc, nil
	case vex.VEX:
		return &doc, nil
	}

	// The predicate was not parsed, read it from its data
	data := predicate.GetData()
	if len(data) == 0 {
		return nil, errors.New("openvex predicate has no data")
	}
	doc, err := vex.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("parsing openvex predicate: %w", err)
	}
	return doc, nil
}
