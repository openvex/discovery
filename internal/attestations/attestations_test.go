// SPDX-FileCopyrightText: Copyright 2026 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package attestations

import (
	"errors"
	"testing"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/openvex/go-vex/pkg/vex"
	cattestation "github.com/policylabs/attestation"
	"github.com/policylabs/collector/repository/filesystem"
	sapi "github.com/policylabs/signer/api/v1"
	"github.com/stretchr/testify/require"

	"github.com/openvex/discovery/pkg/discovery/options"
)

const (
	sha256Algo = "sha256"

	wolfiDigest = "4d31ef1460be2813657ce7ab3cfd0df2a7366a9b72732d4978b2794cbeb8cd32"
	otherDigest = "1111111111111111111111111111111111111111111111111111111111111111"

	wolfiDocID = "https://openvex.dev/docs/example/vex-discovery-test-1"
	otherDocID = "https://openvex.dev/docs/example/vex-discovery-test-2"
)

func testRepository(t *testing.T) cattestation.Repository {
	t.Helper()
	repo, err := filesystem.New(filesystem.WithInitString("testdata/repo"))
	require.NoError(t, err)
	return repo
}

func documentIDs(docs []*vex.VEX) []string {
	ids := make([]string, 0, len(docs))
	for _, doc := range docs {
		ids = append(ids, doc.ID)
	}
	return ids
}

func TestFetchBySubject(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		repos   []cattestation.Repository
		subject cattestation.Subject
		docIDs  []string
		mustErr bool
	}{
		{
			name:    "subject with openvex",
			repos:   []cattestation.Repository{testRepository(t)},
			subject: &intoto.ResourceDescriptor{Digest: map[string]string{sha256Algo: wolfiDigest}},
			docIDs:  []string{wolfiDocID},
		},
		{
			name:    "another subject with openvex",
			repos:   []cattestation.Repository{testRepository(t)},
			subject: &intoto.ResourceDescriptor{Digest: map[string]string{sha256Algo: otherDigest}},
			docIDs:  []string{otherDocID},
		},
		{
			name:    "subject without attestations",
			repos:   []cattestation.Repository{testRepository(t)},
			subject: &intoto.ResourceDescriptor{Digest: map[string]string{sha256Algo: "2222222222222222222222222222222222222222222222222222222222222222"}},
		},
		{
			name:    "no repositories",
			subject: &intoto.ResourceDescriptor{Digest: map[string]string{sha256Algo: wolfiDigest}},
		},
		{
			name:    "subject without digests",
			repos:   []cattestation.Repository{testRepository(t)},
			subject: &intoto.ResourceDescriptor{Name: "wolfi-base"},
			mustErr: true,
		},
		{
			name:    "nil subject",
			repos:   []cattestation.Repository{testRepository(t)},
			mustErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			docs, err := FetchBySubject(options.Default, tc.repos, tc.subject)
			if tc.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.ElementsMatch(t, tc.docIDs, documentIDs(docs))
		})
	}
}

func TestFetchAll(t *testing.T) {
	t.Parallel()

	// All the OpenVEX attestations are returned, whatever their subject
	docs, err := FetchAll(options.Default, []cattestation.Repository{testRepository(t)})
	require.NoError(t, err)
	require.ElementsMatch(t, []string{wolfiDocID, otherDocID}, documentIDs(docs))

	docs, err = FetchAll(options.Default, nil)
	require.NoError(t, err)
	require.Empty(t, docs)
}

func TestDeduplicate(t *testing.T) {
	t.Parallel()
	doc1 := &vex.VEX{Metadata: vex.Metadata{ID: "doc1"}}
	doc1Copy := &vex.VEX{Metadata: vex.Metadata{ID: "doc1"}}
	doc2 := &vex.VEX{Metadata: vex.Metadata{ID: "doc2"}}

	require.Equal(t, []*vex.VEX{doc1, doc2}, Deduplicate([]*vex.VEX{doc1, doc2, nil, doc1Copy, doc2}))
	require.Empty(t, Deduplicate(nil))
}

func TestFetchEnvelopes(t *testing.T) {
	t.Parallel()
	repos := []cattestation.Repository{testRepository(t)}

	// Only the OpenVEX attestations of the subject come back, as envelopes
	envs, err := FetchEnvelopesBySubject(options.Default, repos, &intoto.ResourceDescriptor{
		Digest: map[string]string{sha256Algo: wolfiDigest},
	})
	require.NoError(t, err)
	require.Len(t, envs, 1)
	require.Contains(t, PredicateTypes, envs[0].GetStatement().GetPredicateType())
	require.Equal(t, []string{wolfiDocID}, documentIDs(Documents(options.Default, envs)))

	_, err = FetchEnvelopesBySubject(options.Default, repos, nil)
	require.Error(t, err)

	// All the OpenVEX attestations, whatever their subject
	envs, err = FetchAllEnvelopes(options.Default, repos)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{wolfiDocID, otherDocID}, documentIDs(Documents(options.Default, envs)))

	envs, err = FetchAllEnvelopes(options.Default, nil)
	require.NoError(t, err)
	require.Empty(t, envs)
}

// verifiedEnvelope is an envelope that records if it was verified
type verifiedEnvelope struct {
	cattestation.Envelope
	err   error
	calls int
}

func (ve *verifiedEnvelope) Verify(...any) error {
	ve.calls++
	return ve.err
}

func TestVerify(t *testing.T) {
	t.Parallel()
	good := &verifiedEnvelope{}
	bad := &verifiedEnvelope{err: errors.New("signature does not verify")}
	envs := []cattestation.Envelope{good, nil, bad}

	// Every envelope is verified and those that fail stay in the list
	Verify(options.Default, envs)
	require.Equal(t, 1, good.calls)
	require.Equal(t, 1, bad.calls)
	require.Equal(t, []cattestation.Envelope{good, nil, bad}, envs)

	// The unsigned attestations of the test repository have no verification
	unsigned, err := FetchAllEnvelopes(options.Default, []cattestation.Repository{testRepository(t)})
	require.NoError(t, err)
	Verify(options.Options{}, unsigned)
	for _, env := range unsigned {
		require.Nil(t, env.GetVerification())
	}
}

const (
	actionsIssuer = "https://token.actions.githubusercontent.com"
	googleIssuer  = "https://accounts.google.com"
	testEmail     = "someone@example.com"
	testWorkflow  = "https://github.com/example/actions/.github/workflows/vex.yaml"
	testSource    = "https://github.com/example/project"
)

// signedEnvelope is an envelope with a canned verification
type signedEnvelope struct {
	cattestation.Envelope
	name         string
	verification *sapi.Verification
}

func (se *signedEnvelope) GetVerification() cattestation.Verification {
	if se.verification == nil {
		return nil
	}
	return se.verification
}

// signedBy returns an envelope with a valid sigstore signature
func signedBy(name, issuer, identity, source string) *signedEnvelope {
	return &signedEnvelope{name: name, verification: &sapi.Verification{
		Signature: &sapi.SignatureVerification{
			Verified: true,
			Identities: []*sapi.Identity{{Sigstore: &sapi.IdentitySigstore{
				Issuer: issuer, Identity: identity, SourceRepositoryUri: source,
			}}},
		},
	}}
}

func TestTrusted(t *testing.T) {
	t.Parallel()

	badSignature := signedBy("bad-signature", googleIssuer, testEmail, "")
	badSignature.verification.Signature.Verified = false

	envs := []cattestation.Envelope{
		signedBy("person", googleIssuer, testEmail, ""),
		signedBy("workflow", actionsIssuer, testWorkflow+"@refs/tags/v1.0.0", testSource),
		signedBy("other-caller", actionsIssuer, testWorkflow+"@refs/tags/v1.0.0", "https://github.com/mallory/project"),
		signedBy("other-person", googleIssuer, "mallory@example.com", ""),
		signedBy("other-issuer", "https://issuer.example", testEmail, ""),
		badSignature,
		&signedEnvelope{name: "unsigned"},
		nil,
	}
	identity := func(spec string) *sapi.Identity {
		id, err := sapi.NewIdentityFromSpec(spec)
		require.NoError(t, err)
		return id
	}
	person := identity("sigstore::" + googleIssuer + "::" + testEmail)
	workflow := &sapi.Identity{Sigstore: &sapi.IdentitySigstore{
		IssuerMatch:              &sapi.StringMatcher{Kind: &sapi.StringMatcher_Exact{Exact: actionsIssuer}},
		IdentityMatch:            &sapi.StringMatcher{Kind: &sapi.StringMatcher_Regex{Regex: `https://github\.com/example/actions/.+`}},
		SourceRepositoryUriMatch: &sapi.StringMatcher{Kind: &sapi.StringMatcher_Exact{Exact: testSource}},
	}}

	for _, tc := range []struct {
		name     string
		signers  []*sapi.Identity
		expected []string
	}{
		{"one signer", []*sapi.Identity{person}, []string{"person"}},
		{"matchers, with the source repository", []*sapi.Identity{workflow}, []string{"workflow"}},
		{"any of the signers is enough", []*sapi.Identity{workflow, nil, person}, []string{"person", "workflow"}},
		{"nobody trusted", nil, []string{}},
		{"signer of nothing", []*sapi.Identity{identity("sigstore::" + googleIssuer + "::nobody@example.com")}, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			names := []string{}
			for _, env := range Trusted(options.Options{}, envs, tc.signers) {
				se, ok := env.(*signedEnvelope)
				require.True(t, ok)
				names = append(names, se.name)
			}
			require.Equal(t, tc.expected, names)
		})
	}

	// The unsigned attestations of the test repository are never trusted
	unsigned, err := FetchAllEnvelopes(options.Default, []cattestation.Repository{testRepository(t)})
	require.NoError(t, err)
	require.NotEmpty(t, unsigned)
	Verify(options.Options{}, unsigned)
	require.Empty(t, Trusted(options.Options{}, unsigned, []*sapi.Identity{person}))
}
