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

	// Digest of the wolfi-base e2e fixture image
	wolfiDigest = "4d31ef1460be2813657ce7ab3cfd0df2a7366a9b72732d4978b2794cbeb8cd32"
	wolfiPurl   = "pkg:oci/wolfi-base@sha256%3A" + wolfiDigest + "?repository_url=localhost:5000%2Fwolfi-base"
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

	newFake := func() *discoveryfakes.FakeAgentImplementation {
		impl := &discoveryfakes.FakeAgentImplementation{}
		impl.ParsePurlReturns(&packageurl.PackageURL{}, nil)
		impl.GetPackageProbeReturns(&fakeSubjectProbe{}, nil)
		impl.ResolvePurlReturns(subject, nil)
		impl.FindDocumentsFromSubjectReturns([]*vex.VEX{doc1}, nil)
		return impl
	}

	for _, tc := range []struct {
		name    string
		prepare func(*discoveryfakes.FakeAgentImplementation)
		docIDs  []string
		mustErr bool
	}{
		{
			name:    "documents from the probe",
			prepare: func(*discoveryfakes.FakeAgentImplementation) {},
			docIDs:  []string{doc1ID},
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

			// The package url is resolved only once and the subject is used
			// to query the probe.
			require.Equal(t, 1, impl.ResolvePurlCallCount())
			require.Zero(t, impl.FindDocumentsFromPurlCallCount())
			_, _, probeSubject := impl.FindDocumentsFromSubjectArgsForCall(0)
			require.Same(t, subject, probeSubject)
		})
	}
}
