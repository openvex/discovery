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
