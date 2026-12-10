# OpenVEX Discovery Module

This repository contains the OpenVEX discovery module. The module defines a 
_discovery agent_ that has pluggable modules to look for OpenVEX data associated
with a software component.

## Example Usage

```golang
package main

import (
	"fmt"
	"os"

	"github.com/openvex/discovery/pkg/discovery"
)

func main() {

	// Create a new agent
	agent := discovery.NewAgent()

	// Use the agent to probe the Kubernetes API server container image:
	vexDocuments, err := agent.ProbePurl(
		"pkg:oci/kube-apiserver?repository_url=registry.k8s.io&tag=v1.28.3",
	)

	if err != nil {
		fmt.Fprintf(os.Stderr, err.Error())
		os.Exit(1)
	}

	// The prober returns a document collection. Print how many we got.
	fmt.Printf(
		"Found %d OpenVEX documents associated to package URL\n", len(vexDocuments),
	)

	for _, d := range vexDocuments {
		fmt.Printf(" > Document ID: %s\n", d.ID)
	}
}

```

## Looking in Attestation Repositories

When probing a package URL, the agent resolves it once to the coordinates of
the package and its digest. For a container image, that is its repository and
the image digest. The agent reads the attestations attached to the image in
its registry and can use the digest to look for more OpenVEX attestations in
other places.

To add a place to look in, add an attestation repository to the agent using an
init string of the drivers of
[OpenSSF's PolicyLabs collector](https://github.com/policylabs/collector). For
example, to also read the GitHub attestations store of a repository:

```golang
	agent := discovery.NewAgent()

	// Look for attestations in the GitHub attestations store of org/repo.
	// The GitHub token is read from the GITHUB_TOKEN environment variable.
	if err := agent.AddRepositoryFromString("github:org/repo"); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}

	vexDocuments, err := agent.ProbePurl(
		"pkg:oci/image@sha256%3A4d31ef1460be2813657ce7ab3cfd0df2a7366a9b72732d4978b2794cbeb8cd32?repository_url=ghcr.io%2Forg%2Fimage",
	)
```

If you already know the digest of an artifact, the repositories added to the
agent can be queried without a package URL:

```golang
	vexDocuments, err := agent.ProbeDigest(
		"sha256", "4d31ef1460be2813657ce7ab3cfd0df2a7366a9b72732d4978b2794cbeb8cd32",
	)
```

## Getting the Attestations and Their Signers

The `Probe*` methods return OpenVEX documents. Each has a twin that returns
the attestations the documents were found in, as
[attestation envelopes](https://github.com/policylabs/attestation):
`ProbePurlEnvelopes`, `ProbeSubjectEnvelopes` and `ProbeDigestEnvelopes`.

The agent verifies the signature of each envelope before returning it. Use
them when you need to know who signed a document:

```golang
	envelopes, err := agent.ProbeDigestEnvelopes(
		"sha256", "4d31ef1460be2813657ce7ab3cfd0df2a7366a9b72732d4978b2794cbeb8cd32",
	)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}

	for _, envelope := range envelopes {
		verification := envelope.GetVerification()
		if verification == nil || !verification.GetVerified() {
			// Not signed, or the signature did not verify
			continue
		}
		// The document is the parsed predicate of the statement
		doc, ok := envelope.GetStatement().GetPredicate().GetParsed().(*vex.VEX)
	}
```

Some things to keep in mind:

- **All the attestations found are returned**, including those that are not
  signed and those with a signature that does not verify. Check the
  verification of each envelope before trusting its document.
- **A verified signature only says the attestation was signed.** It is up to
  you to check the identity that signed it is one you trust, or to give the
  agent the signers to trust, see below.
- **The envelopes are not deduplicated**, as the documents are: the same
  document may be attested more than once, by different signers.
- **Only probes that implement `EnvelopeProbe` contribute envelopes.** The
  built in OCI probe does. The repositories added to the agent always do.

## Trusting Signers

Anyone able to write to a place where the agent looks can add OpenVEX data
about an artifact, for example to call it not affected by a vulnerability. To
only get the data of those you trust, give the agent the identities allowed to
sign it:

```golang
	agent := discovery.NewAgent()

	// A person or service account
	err := agent.AddTrustedSignerFromString(
		"sigstore::https://accounts.google.com::someone@example.com",
	)

	// Any workflow of a GitHub repository
	err = agent.AddTrustedSignerFromString(
		`sigstore(regexp)::https://token\.actions\.githubusercontent\.com::https://github\.com/org/repo/.*`,
	)
```

The strings are identity specs of
[OpenSSF's PolicyLabs signer](https://github.com/policylabs/signer). Use
`AddTrustedSigner` to pass the identities built in code, which can also
match other data of the signature, such as the source repository.

Once an agent has trusted signers, all its `Probe*` methods change:

- **Only what a trusted signer signed is returned.** The attestations that
  are not signed, those with a signature that does not verify and those
  signed by someone else are dropped. One trusted signer is enough.
- **Documents that do not come from an attestation are dropped**, as there
  is no signature to check. This is the case of probes that do not implement
  `EnvelopeProbe`.

An agent with no trusted signers returns everything it finds, verified or not.

## Operation

Just as SBOMs, VEX data can be stored in a variety of locations: git repositories.
oci registries, storage buckets, webservers, etc. Some locations make sense for
some software artifact types, some for others. Data can be referenced for example,
in another document like an SBOM or an OpenVEX document and may be living in a
different repository. The distributed nature of VEX makes this disemination possible.

### The OpenVEX discovery agent has two main jobs:

1. Understanding what kind of repositories may contain OpenVEX data for different
component types.
2. Calling the relevant probers to look for and retrieve any OpenVEX documents
in locations associated with an artifact. 

## Module Status

We are slowly building backend drivers to support various use cases. The initial
release supports package urls of type `oci` but we will constantly add more. If
you want support for other purl types, feel free to open a pull request or file
an issue!

