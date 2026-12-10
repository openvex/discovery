// SPDX-FileCopyrightText: Copyright 2023 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package oci

//go:generate go run github.com/maxbrunsfeld/counterfeiter/v6 -generate

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/openvex/go-vex/pkg/vex"
	purl "github.com/package-url/packageurl-go"
	cattestation "github.com/policylabs/attestation"
	"github.com/policylabs/collector/repository/coci"
	"github.com/policylabs/collector/repository/oci"
	"github.com/regclient/regclient"
	"github.com/regclient/regclient/config"

	"github.com/openvex/discovery/internal/attestations"
	"github.com/openvex/discovery/pkg/discovery/options"
	doci "github.com/openvex/discovery/pkg/oci"
)

// repositoryEnvVar is the environment variable cosign reads to look for
// attestations in a repository other than the image's.
const repositoryEnvVar = "COSIGN_REPOSITORY"

type Prober struct {
	Options options.Options
	impl    ociImplementation
}

func New() *Prober {
	p := &Prober{
		impl:    &defaultImplementation{},
		Options: options.Default,
	}
	p.Options.ProberOptions[purl.TypeOCI] = localOptions{}
	return p
}

//counterfeiter:generate . ociImplementation
type ociImplementation interface {
	VerifyOptions(*options.Options) error
	PurlToReference(options.Options, *purl.PackageURL) (name.Reference, error)
	ResolveImageReference(options.Options, name.Reference) (name.Digest, error)
	DownloadDocuments(options.Options, name.Digest) ([]*vex.VEX, error)
	DownloadEnvelopes(options.Options, name.Digest) ([]cattestation.Envelope, error)
}

type defaultImplementation struct{}

type localOptions struct {
	Platform           string
	RepositoryOverride string // COSIGN_REPOSITORY or other repo that overrides the purl repo
}

type platformList []struct {
	hash     v1.Hash
	platform *v1.Platform
}

func (pl *platformList) String() string {
	r := make([]string, 0, len(*pl))
	for _, p := range *pl {
		r = append(r, p.platform.String())
	}
	return strings.Join(r, ", ")
}

// proberOptions returns the OCI prober options from the options set or the
// defaults if none are defined.
func proberOptions(opts options.Options) localOptions {
	if lo, ok := opts.ProberOptions[purl.TypeOCI].(localOptions); ok {
		return lo
	}
	return localOptions{}
}

// FindDocumentsFromPurl implements the logic to search for OpenVEX documents
// attached to a container image
//
//nolint:gocritic
func (prober *Prober) FindDocumentsFromPurl(opts options.Options, p purl.PackageURL) ([]*vex.VEX, error) {
	image, err := prober.resolve(p)
	if err != nil {
		return nil, err
	}

	docs, err := prober.impl.DownloadDocuments(prober.Options, image)
	if err != nil {
		return nil, fmt.Errorf("downloading documents from registry for %s: %w", p.String(), err)
	}

	return docs, nil
}

// resolve returns the digest reference of the image a package URL points to.
//
//nolint:gocritic
func (prober *Prober) resolve(p purl.PackageURL) (name.Digest, error) {
	if err := prober.impl.VerifyOptions(&prober.Options); err != nil {
		return name.Digest{}, fmt.Errorf("verifying options: %w", err)
	}

	ref, err := prober.impl.PurlToReference(prober.Options, &p)
	if err != nil {
		return name.Digest{}, fmt.Errorf("translating purl to image reference: %w", err)
	}

	if ref == nil {
		return name.Digest{}, fmt.Errorf("could not resolve image reference from %s", p)
	}

	image, err := prober.impl.ResolveImageReference(prober.Options, ref)
	if err != nil {
		return name.Digest{}, fmt.Errorf("resolving image reference: %w", err)
	}
	return image, nil
}

// ResolvePurl resolves a package URL to the image it points to and returns
// it as a subject: the image repository as its name and the image digest.
//
//nolint:gocritic
func (prober *Prober) ResolvePurl(opts options.Options, p purl.PackageURL) (cattestation.Subject, error) {
	image, err := prober.resolve(p)
	if err != nil {
		return nil, err
	}

	algo, value, ok := strings.Cut(image.DigestStr(), ":")
	if !ok {
		return nil, fmt.Errorf("unable to read digest of image %s", image)
	}

	return &intoto.ResourceDescriptor{
		Name:   image.Context().Name(),
		Digest: map[string]string{algo: value},
	}, nil
}

// FindDocumentsFromSubject searches for the OpenVEX documents attached to an
// image already resolved with ResolvePurl.
func (prober *Prober) FindDocumentsFromSubject(opts options.Options, subject cattestation.Subject) ([]*vex.VEX, error) {
	if err := prober.impl.VerifyOptions(&prober.Options); err != nil {
		return nil, fmt.Errorf("verifying options: %w", err)
	}

	image, err := subjectToImage(subject)
	if err != nil {
		return nil, err
	}

	docs, err := prober.impl.DownloadDocuments(prober.Options, image)
	if err != nil {
		return nil, fmt.Errorf("downloading documents from registry for %s: %w", image, err)
	}
	return docs, nil
}

// FindEnvelopesFromSubject searches for the OpenVEX attestations attached to
// an image already resolved with ResolvePurl.
func (prober *Prober) FindEnvelopesFromSubject(opts options.Options, subject cattestation.Subject) ([]cattestation.Envelope, error) {
	if err := prober.impl.VerifyOptions(&prober.Options); err != nil {
		return nil, fmt.Errorf("verifying options: %w", err)
	}

	image, err := subjectToImage(subject)
	if err != nil {
		return nil, err
	}

	envs, err := prober.impl.DownloadEnvelopes(prober.Options, image)
	if err != nil {
		return nil, fmt.Errorf("downloading attestations from registry for %s: %w", image, err)
	}
	return envs, nil
}

// subjectToImage returns the digest reference of the image a subject
// generated by ResolvePurl describes.
func subjectToImage(subject cattestation.Subject) (name.Digest, error) {
	if subject == nil || subject.GetName() == "" {
		return name.Digest{}, errors.New("subject has no image repository")
	}
	for algo, value := range subject.GetDigest() {
		image, err := name.NewDigest(fmt.Sprintf("%s@%s:%s", subject.GetName(), algo, value))
		if err != nil {
			return name.Digest{}, fmt.Errorf("parsing image reference from subject: %w", err)
		}
		return image, nil
	}
	return name.Digest{}, errors.New("subject has no image digest")
}

// PurlToReference reads a purl and generates an image reference. It uses GGCR's
// name package to parse it and returns the reference.
func (di *defaultImplementation) PurlToReference(opts options.Options, p *purl.PackageURL) (name.Reference, error) {
	refString, err := doci.PurlToReferenceString(p.String())
	if err != nil {
		return nil, err
	}

	ref, err := name.ParseReference(refString)
	if err != nil {
		return nil, fmt.Errorf("parsing reference %s: %w", refString, err)
	}
	return ref, nil
}

// getIndexPlatforms returns the platforms of the single arch images fronted by
// an image index.
func getIndexPlatforms(im *v1.IndexManifest) platformList {
	platforms := platformList{}
	for i := range im.Manifests {
		if im.Manifests[i].Platform == nil {
			continue
		}
		platforms = append(platforms, struct {
			hash     v1.Hash
			platform *v1.Platform
		}{im.Manifests[i].Digest, im.Manifests[i].Platform})
	}
	return platforms
}

// ResolveImageReference takes an image reference and returns the digest
// reference of the image whose attestations will be read. This process
// involves checking if the image is an index, a single or multi arch image,
// if we have a platform in the options, etc, etc.
func (di *defaultImplementation) ResolveImageReference(opts options.Options, ref name.Reference) (name.Digest, error) {
	if ref == nil {
		return name.Digest{}, errors.New("got nil value when trying to resolve OCI image reference")
	}

	lo := proberOptions(opts)

	desc, err := remote.Get(
		ref, remote.WithContext(attestations.Context(opts)), remote.WithAuthFromKeychain(authn.DefaultKeychain),
	)
	if err != nil {
		return name.Digest{}, fmt.Errorf("fetching image descriptor: %w", err)
	}

	digest := desc.Digest
	isIndex := desc.MediaType.IsIndex()

	// We only allow --platform on multiarch indexes
	if lo.Platform != "" && !isIndex {
		return name.Digest{}, errors.New("specified reference is not a multiarch image")
	}

	// If a platform was specified, then we return the corresponding
	// single arch image if there is one
	if lo.Platform != "" && isIndex {
		opts.Logger.DebugContext(
			opts.Context, "Reference is an index and arch %s defined", "imageRef", ref.String(),
		)
		targetPlatform, err := v1.ParsePlatform(lo.Platform)
		if err != nil {
			return name.Digest{}, fmt.Errorf("parsing platform: %w", err)
		}

		im, err := v1.ParseIndexManifest(bytes.NewReader(desc.Manifest))
		if err != nil {
			return name.Digest{}, fmt.Errorf("parsing index manifest: %w", err)
		}

		platforms := matchPlatform(targetPlatform, getIndexPlatforms(im))
		if len(platforms) == 0 {
			return name.Digest{}, fmt.Errorf("unable to find an attestation for %s", targetPlatform.String())
		}
		if len(platforms) > 1 {
			return name.Digest{}, fmt.Errorf(
				"platform spec matches more than one image architecture: %s",
				platforms.String(),
			)
		}
		digest = platforms[0].hash
	}

	return ref.Context().Digest(digest.String()), nil
}

// matchPlatform filters a list of platforms returning only those matching
// a base. "Based" on ko's internal equivalent while it moves to GGCR.
// https://github.com/google/ko/blob/e6a7a37e26d82a8b2bb6df991c5a6cf6b2728794/pkg/build/gobuild.go#L1020
func matchPlatform(base *v1.Platform, list platformList) platformList {
	ret := platformList{}
	for _, p := range list {
		if base.OS != "" && base.OS != p.platform.OS {
			continue
		}
		if base.Architecture != "" && base.Architecture != p.platform.Architecture {
			continue
		}
		if base.Variant != "" && base.Variant != p.platform.Variant {
			continue
		}

		if base.OSVersion != "" && p.platform.OSVersion != base.OSVersion {
			if base.OS != "windows" {
				continue
			} else { //nolint: revive
				if pcount, bcount := strings.Count(base.OSVersion, "."), strings.Count(p.platform.OSVersion, "."); pcount == 2 && bcount == 3 {
					if base.OSVersion != p.platform.OSVersion[:strings.LastIndex(p.platform.OSVersion, ".")] {
						continue
					}
				} else {
					continue
				}
			}
		}
		ret = append(ret, p)
	}

	return ret
}

// attestationRepositories returns the collector repositories that read the
// attestations attached to an image: those attached through the OCI referrers
// API (the cosign v3 layout) and those in the cosign tag layout (the `.att`
// tag next to the image).
//
// Both read the attestations from the image repository unless another one is
// set in the options or in COSIGN_REPOSITORY, as cosign does.
func attestationRepositories(opts options.Options, image name.Digest) ([]cattestation.Repository, error) {
	target := image
	override := proberOptions(opts).RepositoryOverride
	if override == "" {
		override = os.Getenv(repositoryEnvVar)
	}
	if override != "" {
		repo, err := name.NewRepository(override)
		if err != nil {
			return nil, fmt.Errorf("parsing override repository: %w", err)
		}
		target = repo.Digest(image.DigestStr())
	}

	regOpts := []regclient.Opt{regclient.WithDockerCreds(), regclient.WithDockerCerts()}
	// Talk to local and private network registries over plain HTTP, as
	// go-containerregistry and the docker tooling do.
	if registry := target.Context().Registry; registry.Scheme() == "http" {
		regOpts = append(regOpts, regclient.WithConfigHost(config.Host{
			Name: registry.RegistryStr(),
			TLS:  config.TLSDisabled,
		}))
	}
	referrers, err := oci.New(oci.WithReference(target.String()), oci.WithRegClientOpts(regOpts...))
	if err != nil {
		return nil, fmt.Errorf("creating referrers repository: %w", err)
	}

	legacy, err := coci.New(
		coci.WithReference(target.String()),
		coci.WithReadSignatures(false),
		coci.WithReadSBOMs(false),
	)
	if err != nil {
		return nil, fmt.Errorf("creating legacy attestation repository: %w", err)
	}

	return []cattestation.Repository{referrers, legacy}, nil
}

// DownloadDocuments retrieves the OpenVEX documents attested to an image
// from the registry
func (di *defaultImplementation) DownloadDocuments(opts options.Options, image name.Digest) ([]*vex.VEX, error) {
	repos, err := attestationRepositories(opts, image)
	if err != nil {
		return nil, err
	}
	return attestations.FetchAll(opts, repos)
}

// DownloadEnvelopes retrieves the OpenVEX attestations of an image from the
// registry
func (di *defaultImplementation) DownloadEnvelopes(opts options.Options, image name.Digest) ([]cattestation.Envelope, error) {
	repos, err := attestationRepositories(opts, image)
	if err != nil {
		return nil, err
	}
	return attestations.FetchAllEnvelopes(opts, repos)
}

// VerifyOptions checks the options and returns an error if there is something wrong
func (di *defaultImplementation) VerifyOptions(opts *options.Options) error {
	if opts.ProberOptions == nil {
		opts.ProberOptions = map[string]interface{}{}
	}
	if _, ok := opts.ProberOptions[purl.TypeOCI]; !ok {
		opts.ProberOptions[purl.TypeOCI] = localOptions{}
	}
	return nil
}

// SetOptions sets the probe's options
func (prober *Prober) SetOptions(opts options.Options) {
	prober.Options = opts
}
