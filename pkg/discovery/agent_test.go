// SPDX-FileCopyrightText: Copyright 2023 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package discovery_test

import (
	"fmt"
	"testing"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/openvex/go-vex/pkg/vex"
	"github.com/package-url/packageurl-go"
	"github.com/policylabs/attestation"
	sapi "github.com/policylabs/signer/api/v1"
	"github.com/stretchr/testify/require"

	"github.com/openvex/discovery/pkg/discovery"
	"github.com/openvex/discovery/pkg/discovery/discoveryfakes"
	"github.com/openvex/discovery/pkg/discovery/options"
)

func TestProbePurl(t *testing.T) {
	syntErr := fmt.Errorf("synthetic error")
	for _, tc := range []struct {
		name    string
		prepare func(*discovery.Agent)
		mustErr bool
	}{
		{
			name: "success",
			prepare: func(a *discovery.Agent) {
				impl := &discoveryfakes.FakeAgentImplementation{}
				impl.FindDocumentsFromPurlReturns([]*vex.VEX{{}}, nil)
				a.SetImplementation(impl)
			},
			mustErr: false,
		},
		{
			name: "parsepParsePurl fails",
			prepare: func(a *discovery.Agent) {
				impl := &discoveryfakes.FakeAgentImplementation{}
				impl.ParsePurlReturns(&packageurl.PackageURL{}, syntErr)
				a.SetImplementation(impl)
			},
			mustErr: true,
		},
		{
			name: "GetPackageProbe fails",
			prepare: func(a *discovery.Agent) {
				impl := &discoveryfakes.FakeAgentImplementation{}
				impl.ParsePurlReturns(&packageurl.PackageURL{}, nil)
				impl.GetPackageProbeReturns(nil, syntErr)
				a.SetImplementation(impl)
			},
			mustErr: true,
		},
		{
			name: "FindDocumentsFromPurl fails",
			prepare: func(a *discovery.Agent) {
				impl := &discoveryfakes.FakeAgentImplementation{}
				impl.ParsePurlReturns(&packageurl.PackageURL{}, nil)
				impl.FindDocumentsFromPurlReturns(nil, syntErr)
				a.SetImplementation(impl)
			},
			mustErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agent := discovery.NewAgent()
			tc.prepare(agent)
			docs, err := agent.ProbePurl("pkg:oci/scratch@sha256%3A0000000000000000000000000000000000000000000000000000000000000000")
			if tc.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, docs)
		})
	}
}

const (
	sha256Algo = "sha256"

	doc1ID = "doc1"
	doc2ID = "doc2"

	// Digest of the wolfi-base e2e fixture image
	wolfiDigest = "4d31ef1460be2813657ce7ab3cfd0df2a7366a9b72732d4978b2794cbeb8cd32"
	wolfiPurl   = "pkg:oci/wolfi-base@sha256%3A" + wolfiDigest + "?repository_url=localhost:5000%2Fwolfi-base"

	// Document attested to the wolfi-base image in the registry
	wolfiRegistryDocID = "https://openvex.dev/docs/public/vex-c1ae96df340840e7b55ea5767f45bb831b705d9db7df623f4a9f557fc50d7636"

	// Documents in the attestations in testdata/repo
	wolfiRepoDocID = "https://openvex.dev/docs/example/vex-discovery-test-1"
	otherRepoDocID = "https://openvex.dev/docs/example/vex-discovery-test-2"

	testRepository = "fs:testdata/repo"

	wolfiName = "wolfi-base"
)

func documentIDs(docs []*vex.VEX) []string {
	ids := make([]string, 0, len(docs))
	for _, doc := range docs {
		ids = append(ids, doc.ID)
	}
	return ids
}

// fakeSubjectProbe is a probe that resolves package urls to a subject
type fakeSubjectProbe struct {
	discovery.VexProbe
}

func (*fakeSubjectProbe) ResolvePurl(options.Options, packageurl.PackageURL) (attestation.Subject, error) {
	return nil, nil
}

func (*fakeSubjectProbe) FindDocumentsFromSubject(options.Options, attestation.Subject) ([]*vex.VEX, error) {
	return nil, nil
}

func TestProbePurlSubject(t *testing.T) {
	t.Parallel()
	syntErr := fmt.Errorf("synthetic error")
	subject := &intoto.ResourceDescriptor{Digest: map[string]string{sha256Algo: wolfiDigest}}
	doc1 := &vex.VEX{Metadata: vex.Metadata{ID: doc1ID}}
	doc2 := &vex.VEX{Metadata: vex.Metadata{ID: doc2ID}}

	newFake := func() *discoveryfakes.FakeAgentImplementation {
		impl := &discoveryfakes.FakeAgentImplementation{}
		impl.ParsePurlReturns(&packageurl.PackageURL{}, nil)
		impl.GetPackageProbeReturns(&fakeSubjectProbe{}, nil)
		impl.ResolvePurlReturns(subject, nil)
		impl.FindDocumentsFromSubjectReturns([]*vex.VEX{doc1}, nil)
		impl.FindDocumentsInRepositoriesReturns([]*vex.VEX{doc2}, nil)
		return impl
	}

	for _, tc := range []struct {
		name    string
		prepare func(*discoveryfakes.FakeAgentImplementation)
		docIDs  []string
		mustErr bool
	}{
		{
			name:    "documents from the probe and the repositories",
			prepare: func(*discoveryfakes.FakeAgentImplementation) {},
			docIDs:  []string{doc1ID, doc2ID},
		},
		{
			name: "repeated documents",
			prepare: func(impl *discoveryfakes.FakeAgentImplementation) {
				impl.FindDocumentsInRepositoriesReturns([]*vex.VEX{{Metadata: vex.Metadata{ID: doc1ID}}, doc2}, nil)
			},
			docIDs: []string{doc1ID, doc2ID},
		},
		{
			name: "ResolvePurl fails",
			prepare: func(impl *discoveryfakes.FakeAgentImplementation) {
				impl.ResolvePurlReturns(nil, syntErr)
			},
			mustErr: true,
		},
		{
			name: "FindDocumentsFromSubject fails",
			prepare: func(impl *discoveryfakes.FakeAgentImplementation) {
				impl.FindDocumentsFromSubjectReturns(nil, syntErr)
			},
			mustErr: true,
		},
		{
			name: "FindDocumentsInRepositories fails",
			prepare: func(impl *discoveryfakes.FakeAgentImplementation) {
				impl.FindDocumentsInRepositoriesReturns(nil, syntErr)
			},
			mustErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			impl := newFake()
			tc.prepare(impl)
			agent := discovery.NewAgent()
			agent.SetImplementation(impl)

			docs, err := agent.ProbePurl(wolfiPurl)
			if tc.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.docIDs, documentIDs(docs))

			// The package url is resolved only once and the same subject is
			// used to query the probe and the repositories.
			require.Equal(t, 1, impl.ResolvePurlCallCount())
			require.Zero(t, impl.FindDocumentsFromPurlCallCount())
			_, _, probeSubject := impl.FindDocumentsFromSubjectArgsForCall(0)
			require.Same(t, subject, probeSubject)
			_, _, reposSubject := impl.FindDocumentsInRepositoriesArgsForCall(0)
			require.Same(t, subject, reposSubject)
		})
	}
}

func TestAddRepositoryFromString(t *testing.T) {
	t.Parallel()
	agent := discovery.NewAgent()
	require.NoError(t, agent.AddRepositoryFromString(testRepository))
	require.Error(t, agent.AddRepositoryFromString("nosuchdriver:somewhere"))
}

func TestProbeDigest(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name         string
		repositories []string
		algorithm    string
		value        string
		docIDs       []string
		mustErr      bool
	}{
		{
			name:         "digest with openvex",
			repositories: []string{testRepository},
			algorithm:    sha256Algo,
			value:        wolfiDigest,
			docIDs:       []string{wolfiRepoDocID},
		},
		{
			name:         "another digest with openvex",
			repositories: []string{testRepository},
			algorithm:    sha256Algo,
			value:        "1111111111111111111111111111111111111111111111111111111111111111",
			docIDs:       []string{otherRepoDocID},
		},
		{
			name:         "same repository added twice",
			repositories: []string{testRepository, testRepository},
			algorithm:    sha256Algo,
			value:        wolfiDigest,
			docIDs:       []string{wolfiRepoDocID},
		},
		{
			name:         "digest without attestations",
			repositories: []string{testRepository},
			algorithm:    sha256Algo,
			value:        "2222222222222222222222222222222222222222222222222222222222222222",
		},
		{
			name:      "no repositories",
			algorithm: sha256Algo,
			value:     wolfiDigest,
		},
		{
			name:         "no algorithm",
			repositories: []string{testRepository},
			value:        wolfiDigest,
			mustErr:      true,
		},
		{
			name:         "no value",
			repositories: []string{testRepository},
			algorithm:    sha256Algo,
			mustErr:      true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			agent := discovery.NewAgent()
			for _, init := range tc.repositories {
				require.NoError(t, agent.AddRepositoryFromString(init))
			}

			docs, err := agent.ProbeDigest(tc.algorithm, tc.value)
			if tc.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.ElementsMatch(t, tc.docIDs, documentIDs(docs))
		})
	}
}

func TestProbeSubject(t *testing.T) {
	t.Parallel()
	agent := discovery.NewAgent()
	require.NoError(t, agent.AddRepositoryFromString(testRepository))

	docs, err := agent.ProbeSubject(&intoto.ResourceDescriptor{
		Name:   wolfiName,
		Digest: map[string]string{sha256Algo: wolfiDigest},
	})
	require.NoError(t, err)
	require.Equal(t, []string{wolfiRepoDocID}, documentIDs(docs))

	_, err = agent.ProbeSubject(nil)
	require.Error(t, err)
	_, err = agent.ProbeSubject(&intoto.ResourceDescriptor{Name: wolfiName})
	require.Error(t, err)
}

// TestProbePurlRepositories probes the wolfi-base image in the e2e registry
// with and without repositories added to the agent.
func TestProbePurlRepositories(t *testing.T) {
	for _, tc := range []struct {
		name         string
		repositories []string
		purl         string
		docIDs       []string
	}{
		{
			name:   "no repositories",
			purl:   wolfiPurl,
			docIDs: []string{wolfiRegistryDocID},
		},
		{
			name:         "registry and repository",
			repositories: []string{testRepository},
			purl:         wolfiPurl,
			docIDs:       []string{wolfiRegistryDocID, wolfiRepoDocID},
		},
		{
			name:         "by tag",
			repositories: []string{testRepository},
			purl:         "pkg:oci/wolfi-base?repository_url=localhost:5000%2Fwolfi-base&tag=latest",
			docIDs:       []string{wolfiRegistryDocID, wolfiRepoDocID},
		},
		{
			// notsigned is the same image as wolfi-base, without attestations
			name:         "repository only",
			repositories: []string{testRepository},
			purl:         "pkg:oci/notsigned?repository_url=localhost:5000%2Fnotsigned&tag=latest",
			docIDs:       []string{wolfiRepoDocID},
		},
		{
			name:         "image without documents in the repository",
			repositories: []string{testRepository},
			purl:         "pkg:oci/scanner-test?repository_url=localhost:5000%2Fscanner-test&tag=unfixed-vulnerabilities-wolfi",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agent := discovery.NewAgent()
			for _, init := range tc.repositories {
				require.NoError(t, agent.AddRepositoryFromString(init))
			}

			docs, err := agent.ProbePurl(tc.purl)
			require.NoError(t, err)
			require.ElementsMatch(t, tc.docIDs, documentIDs(docs))
		})
	}
}

// fakeVexProbe is a probe that can only look for documents from a package url
type fakeVexProbe struct {
	discovery.VexProbe
}

// fakeEnvelopeProbe is a probe that can also return attestation envelopes
type fakeEnvelopeProbe struct {
	fakeSubjectProbe
}

func (*fakeEnvelopeProbe) FindEnvelopesFromSubject(options.Options, attestation.Subject) ([]attestation.Envelope, error) {
	return nil, nil
}

// namedEnvelope is an envelope that can be told apart in a list
type namedEnvelope struct {
	attestation.Envelope
	name string
}

func TestProbePurlEnvelopes(t *testing.T) {
	t.Parallel()
	syntErr := fmt.Errorf("synthetic error")
	subject := &intoto.ResourceDescriptor{Digest: map[string]string{sha256Algo: wolfiDigest}}
	fromProbe := &namedEnvelope{name: "probe"}
	fromRepos := &namedEnvelope{name: "repositories"}

	for _, tc := range []struct {
		name     string
		probe    discovery.VexProbe
		prepare  func(*discoveryfakes.FakeAgentImplementation)
		expected []attestation.Envelope
		resolves bool
		mustErr  bool
	}{
		{
			name:     "envelopes from the probe and the repositories",
			probe:    &fakeEnvelopeProbe{},
			expected: []attestation.Envelope{fromProbe, fromRepos},
			resolves: true,
		},
		{
			name:     "probe that returns no envelopes",
			probe:    &fakeSubjectProbe{},
			expected: []attestation.Envelope{fromRepos},
			resolves: true,
		},
		{
			name:     "probe that cannot resolve the purl",
			probe:    &fakeVexProbe{},
			expected: []attestation.Envelope{},
		},
		{
			name:  "ResolvePurl fails",
			probe: &fakeEnvelopeProbe{},
			prepare: func(impl *discoveryfakes.FakeAgentImplementation) {
				impl.ResolvePurlReturns(nil, syntErr)
			},
			mustErr: true,
		},
		{
			name:  "FindEnvelopesFromSubject fails",
			probe: &fakeEnvelopeProbe{},
			prepare: func(impl *discoveryfakes.FakeAgentImplementation) {
				impl.FindEnvelopesFromSubjectReturns(nil, syntErr)
			},
			mustErr: true,
		},
		{
			name:  "FindEnvelopesInRepositories fails",
			probe: &fakeEnvelopeProbe{},
			prepare: func(impl *discoveryfakes.FakeAgentImplementation) {
				impl.FindEnvelopesInRepositoriesReturns(nil, syntErr)
			},
			mustErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			impl := &discoveryfakes.FakeAgentImplementation{}
			impl.ParsePurlReturns(&packageurl.PackageURL{}, nil)
			impl.GetPackageProbeReturns(tc.probe, nil)
			impl.ResolvePurlReturns(subject, nil)
			impl.FindEnvelopesFromSubjectReturns([]attestation.Envelope{fromProbe}, nil)
			impl.FindEnvelopesInRepositoriesReturns([]attestation.Envelope{fromRepos}, nil)
			if tc.prepare != nil {
				tc.prepare(impl)
			}
			agent := discovery.NewAgent()
			agent.SetImplementation(impl)

			envs, err := agent.ProbePurlEnvelopes(wolfiPurl)
			if tc.mustErr {
				require.Error(t, err)
				require.Zero(t, impl.VerifyEnvelopesCallCount())
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.expected, envs)

			// No documents are read to get the envelopes
			require.Zero(t, impl.FindDocumentsFromPurlCallCount())
			require.Zero(t, impl.FindDocumentsFromSubjectCallCount())
			require.Zero(t, impl.FindDocumentsInRepositoriesCallCount())

			if !tc.resolves {
				require.Zero(t, impl.ResolvePurlCallCount())
				require.Zero(t, impl.VerifyEnvelopesCallCount())
				return
			}

			// The package url is resolved once and all the envelopes found
			// are verified before returning them.
			require.Equal(t, 1, impl.ResolvePurlCallCount())
			_, _, reposSubject := impl.FindEnvelopesInRepositoriesArgsForCall(0)
			require.Same(t, subject, reposSubject)
			require.Equal(t, 1, impl.VerifyEnvelopesCallCount())
			_, verified := impl.VerifyEnvelopesArgsForCall(0)
			require.Equal(t, tc.expected, verified)
		})
	}
}

func TestProbeDigestEnvelopes(t *testing.T) {
	t.Parallel()
	agent := discovery.NewAgent()
	require.NoError(t, agent.AddRepositoryFromString(testRepository))
	// The same repository twice: envelopes are not deduplicated
	require.NoError(t, agent.AddRepositoryFromString(testRepository))

	envs, err := agent.ProbeDigestEnvelopes(sha256Algo, wolfiDigest)
	require.NoError(t, err)
	require.Len(t, envs, 2)
	for _, env := range envs {
		doc, ok := env.GetStatement().GetPredicate().GetParsed().(*vex.VEX)
		require.True(t, ok)
		require.Equal(t, wolfiRepoDocID, doc.ID)
		// The attestations of the test repository are not signed
		require.Nil(t, env.GetVerification())
	}

	// The documents of the same digest, for comparison, are deduplicated
	docs, err := agent.ProbeDigest(sha256Algo, wolfiDigest)
	require.NoError(t, err)
	require.Len(t, docs, 1)

	// Nothing found is an empty list
	envs, err = agent.ProbeDigestEnvelopes(sha256Algo, "2222222222222222222222222222222222222222222222222222222222222222")
	require.NoError(t, err)
	require.NotNil(t, envs)
	require.Empty(t, envs)

	envs, err = discovery.NewAgent().ProbeDigestEnvelopes(sha256Algo, wolfiDigest)
	require.NoError(t, err)
	require.Empty(t, envs)

	_, err = agent.ProbeDigestEnvelopes("", wolfiDigest)
	require.Error(t, err)
	_, err = agent.ProbeDigestEnvelopes(sha256Algo, "")
	require.Error(t, err)
	_, err = agent.ProbeSubjectEnvelopes(nil)
	require.Error(t, err)
	_, err = agent.ProbeSubjectEnvelopes(&intoto.ResourceDescriptor{Name: wolfiName})
	require.Error(t, err)
}

func TestTrustedSigners(t *testing.T) {
	t.Parallel()
	const signer = "sigstore::https://accounts.google.com::someone@example.com"

	t.Run("identity specs", func(t *testing.T) {
		t.Parallel()
		agent := discovery.NewAgent()
		require.NoError(t, agent.AddTrustedSignerFromString(signer))
		require.NoError(t, agent.AddTrustedSignerFromString(
			`sigstore(regexp)::https://token\.actions\.githubusercontent\.com::https://github\.com/org/repo/.*`,
		))
		require.Error(t, agent.AddTrustedSignerFromString("not an identity"))
		require.Error(t, agent.AddTrustedSignerFromString(""))
	})

	// The attestations in the test repository are not signed: an agent with
	// trusted signers returns none of them, nor their documents.
	t.Run("unsigned attestations", func(t *testing.T) {
		t.Parallel()
		agent := discovery.NewAgent()
		require.NoError(t, agent.AddRepositoryFromString(testRepository))

		docs, err := agent.ProbeDigest(sha256Algo, wolfiDigest)
		require.NoError(t, err)
		require.Len(t, docs, 1)

		require.NoError(t, agent.AddTrustedSignerFromString(signer))

		docs, err = agent.ProbeDigest(sha256Algo, wolfiDigest)
		require.NoError(t, err)
		require.Empty(t, docs)

		envs, err := agent.ProbeDigestEnvelopes(sha256Algo, wolfiDigest)
		require.NoError(t, err)
		require.Empty(t, envs)

		// Nil identities are not signers
		open := discovery.NewAgent()
		require.NoError(t, open.AddRepositoryFromString(testRepository))
		open.AddTrustedSigner(nil)
		docs, err = open.ProbeDigest(sha256Algo, wolfiDigest)
		require.NoError(t, err)
		require.Len(t, docs, 1)
	})

	subject := &intoto.ResourceDescriptor{Digest: map[string]string{sha256Algo: wolfiDigest}}
	trusted := &namedEnvelope{name: "trusted"}
	untrusted := &namedEnvelope{name: "untrusted"}
	doc1 := &vex.VEX{Metadata: vex.Metadata{ID: doc1ID}}
	identity := &sapi.Identity{}

	newFake := func(probe discovery.VexProbe) *discoveryfakes.FakeAgentImplementation {
		impl := &discoveryfakes.FakeAgentImplementation{}
		impl.ParsePurlReturns(&packageurl.PackageURL{}, nil)
		impl.GetPackageProbeReturns(probe, nil)
		impl.ResolvePurlReturns(subject, nil)
		impl.FindEnvelopesFromSubjectReturns([]attestation.Envelope{untrusted}, nil)
		impl.FindEnvelopesInRepositoriesReturns([]attestation.Envelope{trusted}, nil)
		impl.TrustedEnvelopesReturns([]attestation.Envelope{trusted})
		impl.ExtractDocumentsReturns([]*vex.VEX{doc1, {Metadata: vex.Metadata{ID: doc1ID}}})
		// What an agent without signers would return
		impl.FindDocumentsFromPurlReturns([]*vex.VEX{{Metadata: vex.Metadata{ID: doc2ID}}}, nil)
		impl.FindDocumentsFromSubjectReturns([]*vex.VEX{{Metadata: vex.Metadata{ID: doc2ID}}}, nil)
		impl.FindDocumentsInRepositoriesReturns([]*vex.VEX{{Metadata: vex.Metadata{ID: doc2ID}}}, nil)
		return impl
	}
	requireFiltered := func(t *testing.T, impl *discoveryfakes.FakeAgentImplementation, found []attestation.Envelope) {
		t.Helper()
		// The envelopes are verified, then filtered by the signers
		require.Equal(t, 1, impl.VerifyEnvelopesCallCount())
		require.Equal(t, 1, impl.TrustedEnvelopesCallCount())
		_, envs, signers := impl.TrustedEnvelopesArgsForCall(0)
		require.Equal(t, found, envs)
		require.Equal(t, []*sapi.Identity{identity}, signers)
		// And no documents are read from anywhere else
		require.Zero(t, impl.FindDocumentsFromPurlCallCount())
		require.Zero(t, impl.FindDocumentsFromSubjectCallCount())
		require.Zero(t, impl.FindDocumentsInRepositoriesCallCount())
	}

	t.Run("envelopes of a purl", func(t *testing.T) {
		t.Parallel()
		impl := newFake(&fakeEnvelopeProbe{})
		agent := discovery.NewAgent()
		agent.SetImplementation(impl)
		agent.AddTrustedSigner(identity)

		envs, err := agent.ProbePurlEnvelopes(wolfiPurl)
		require.NoError(t, err)
		require.Equal(t, []attestation.Envelope{trusted}, envs)
		requireFiltered(t, impl, []attestation.Envelope{untrusted, trusted})
	})

	t.Run("documents of a purl", func(t *testing.T) {
		t.Parallel()
		impl := newFake(&fakeEnvelopeProbe{})
		agent := discovery.NewAgent()
		agent.SetImplementation(impl)
		agent.AddTrustedSigner(identity)

		docs, err := agent.ProbePurl(wolfiPurl)
		require.NoError(t, err)
		// The documents of the trusted envelopes, deduplicated
		require.Equal(t, []string{doc1ID}, documentIDs(docs))
		requireFiltered(t, impl, []attestation.Envelope{untrusted, trusted})
		_, extracted := impl.ExtractDocumentsArgsForCall(0)
		require.Equal(t, []attestation.Envelope{trusted}, extracted)
	})

	t.Run("documents of a subject", func(t *testing.T) {
		t.Parallel()
		impl := newFake(&fakeEnvelopeProbe{})
		agent := discovery.NewAgent()
		agent.SetImplementation(impl)
		agent.AddTrustedSigner(identity)

		docs, err := agent.ProbeSubject(subject)
		require.NoError(t, err)
		require.Equal(t, []string{doc1ID}, documentIDs(docs))
		requireFiltered(t, impl, []attestation.Envelope{trusted})
	})

	// Probes that cannot return attestations have nothing to verify: their
	// documents are left out when there are trusted signers.
	t.Run("probe without envelopes", func(t *testing.T) {
		t.Parallel()
		impl := newFake(&fakeSubjectProbe{})
		agent := discovery.NewAgent()
		agent.SetImplementation(impl)
		agent.AddTrustedSigner(identity)

		docs, err := agent.ProbePurl(wolfiPurl)
		require.NoError(t, err)
		require.Equal(t, []string{doc1ID}, documentIDs(docs))
		requireFiltered(t, impl, []attestation.Envelope{trusted})
		require.Zero(t, impl.FindEnvelopesFromSubjectCallCount())
	})

	t.Run("probe that cannot resolve the purl", func(t *testing.T) {
		t.Parallel()
		impl := newFake(&fakeVexProbe{})
		impl.ExtractDocumentsReturns(nil)
		agent := discovery.NewAgent()
		agent.SetImplementation(impl)
		agent.AddTrustedSigner(identity)

		docs, err := agent.ProbePurl(wolfiPurl)
		require.NoError(t, err)
		require.Empty(t, docs)
		require.Zero(t, impl.FindDocumentsFromPurlCallCount())
	})

	// Without trusted signers nothing is filtered
	t.Run("no signers", func(t *testing.T) {
		t.Parallel()
		impl := newFake(&fakeEnvelopeProbe{})
		agent := discovery.NewAgent()
		agent.SetImplementation(impl)

		envs, err := agent.ProbePurlEnvelopes(wolfiPurl)
		require.NoError(t, err)
		require.Equal(t, []attestation.Envelope{untrusted, trusted}, envs)
		require.Zero(t, impl.TrustedEnvelopesCallCount())

		docs, err := agent.ProbePurl(wolfiPurl)
		require.NoError(t, err)
		require.Equal(t, []string{doc2ID}, documentIDs(docs))
		require.Zero(t, impl.TrustedEnvelopesCallCount())
		require.Zero(t, impl.ExtractDocumentsCallCount())
	})
}
