// SPDX-FileCopyrightText: Copyright 2023 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"fmt"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/openvex/go-vex/pkg/vex"
	purl "github.com/package-url/packageurl-go"
	"github.com/stretchr/testify/require"

	"github.com/openvex/discovery/pkg/discovery/options"
	"github.com/openvex/discovery/pkg/probers/oci/ocifakes"
)

func TestDownloadDocuments(t *testing.T) {
	const (
		wolfiRef     = "localhost:5000/wolfi-base:latest"
		notsignedRef = "localhost:5000/notsigned:latest"

		wolfiDocID  = "https://openvex.dev/docs/public/vex-c1ae96df340840e7b55ea5767f45bb831b705d9db7df623f4a9f557fc50d7636"
		alpineDocID = "https://openvex.dev/docs/public/vex-bcdbbda13e54cc51f1b15bee62cd470a390cece3a15e90081a55f961afad7402"
	)

	withLocalOptions := func(lo localOptions) options.Options {
		opts := options.Default
		opts.ProberOptions = map[string]interface{}{purl.TypeOCI: lo}
		return opts
	}

	impl := defaultImplementation{}
	for _, tc := range []struct {
		name       string
		options    options.Options
		repository string // value of COSIGN_REPOSITORY
		reference  string
		docIDs     []string
		mustErr    bool
	}{
		{
			name:      "image with openvex",
			options:   options.Default,
			reference: wolfiRef,
			docIDs:    []string{wolfiDocID},
		},
		{
			name:      "image with openvex by digest",
			options:   options.Default,
			reference: "localhost:5000/wolfi-base@sha256:4d31ef1460be2813657ce7ab3cfd0df2a7366a9b72732d4978b2794cbeb8cd32",
			docIDs:    []string{wolfiDocID},
		},
		{
			name:      "no attestations",
			options:   options.Default,
			reference: notsignedRef,
		},
		{
			name:      "image without openvex attestations",
			options:   options.Default,
			reference: "localhost:5000/scanner-test:unfixed-vulnerabilities-wolfi",
		},
		{
			name:      "index with openvex",
			options:   options.Default,
			reference: "localhost:5000/alpine-cves:latest",
			docIDs:    []string{alpineDocID},
		},
		{
			name:      "index with openvex by digest",
			options:   options.Default,
			reference: "localhost:5000/alpine-cves@sha256:eece025e432126ce23f223450a0326fbebde39cdf496a85d8c016293fc851978",
			docIDs:    []string{alpineDocID},
		},
		{
			// The attestation is attached to the index, not to its images
			name:      "platform image of attested index by digest",
			options:   options.Default,
			reference: "localhost:5000/alpine-cves@sha256:48d9183eb12a05c99bcc0bf44a003607b8e941e1d4f41f9ad12bdcc4b5672f86",
		},
		{
			name:      "platform image of attested index",
			options:   withLocalOptions(localOptions{Platform: "linux/amd64"}),
			reference: "localhost:5000/alpine-cves:latest",
		},
		{
			name:      "platform on single arch image",
			options:   withLocalOptions(localOptions{Platform: "linux/amd64"}),
			reference: wolfiRef,
			mustErr:   true,
		},
		{
			// notsigned is the same image as wolfi-base
			name:      "repository override option",
			options:   withLocalOptions(localOptions{RepositoryOverride: "localhost:5000/wolfi-base"}),
			reference: notsignedRef,
			docIDs:    []string{wolfiDocID},
		},
		{
			name:       "repository override from environment",
			options:    options.Default,
			repository: "localhost:5000/wolfi-base",
			reference:  notsignedRef,
			docIDs:     []string{wolfiDocID},
		},
		{
			name:       "repository override without attestations",
			options:    options.Default,
			repository: "localhost:5000/notsigned",
			reference:  wolfiRef,
		},
		{
			name:      "image not found",
			options:   options.Default,
			reference: "localhost:5000/doesnotexist:latest",
			mustErr:   true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(repositoryEnvVar, tc.repository)

			ref, err := name.ParseReference(tc.reference)
			require.NoError(t, err)

			docs, err := downloadReference(&impl, tc.options, ref)
			if tc.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)

			ids := []string{}
			for _, doc := range docs {
				ids = append(ids, doc.ID)
			}
			require.ElementsMatch(t, tc.docIDs, ids)
		})
	}
}

// downloadReference resolves an image reference and downloads its documents.
func downloadReference(impl *defaultImplementation, opts options.Options, ref name.Reference) ([]*vex.VEX, error) {
	image, err := impl.ResolveImageReference(opts, ref)
	if err != nil {
		return nil, err
	}
	return impl.DownloadDocuments(opts, image)
}

func TestFindDocumentsFromPurl(t *testing.T) {
	prober := New()
	p, err := purl.FromString("pkg:oci/scratch@sha256%3A0000000000000000000000000000000000000000000000000000000000000000")
	require.NoError(t, err)
	syntErr := fmt.Errorf("synthetic error")
	for _, tc := range []struct {
		name    string
		options options.Options
		prepare func(*Prober)
		mustErr bool
	}{
		{
			name: "success",
			prepare: func(p *Prober) {
				impl := &ocifakes.FakeOciImplementation{}
				impl.PurlToReferenceReturns(name.MustParseReference("scratch"), nil)
				impl.DownloadDocumentsReturns([]*vex.VEX{{}}, nil)
				p.impl = impl
			},
		},
		{
			name: "purltoreference fails",
			prepare: func(p *Prober) {
				impl := &ocifakes.FakeOciImplementation{}
				impl.PurlToReferenceReturns(nil, syntErr)
				p.impl = impl
			},
			mustErr: true,
		},
		{
			name: "resolveimagereference fails",
			prepare: func(p *Prober) {
				impl := &ocifakes.FakeOciImplementation{}
				impl.ResolveImageReferenceReturns(name.Digest{}, syntErr)
				p.impl = impl
			},
			mustErr: true,
		},
		{
			name: "dowenloaddocuments fails",
			prepare: func(p *Prober) {
				impl := &ocifakes.FakeOciImplementation{}
				impl.DownloadDocumentsReturns(nil, syntErr)
				p.impl = impl
			},
			mustErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.prepare(prober)
			docs, err := prober.FindDocumentsFromPurl(tc.options, p)
			if tc.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, docs)
		})
	}
}
