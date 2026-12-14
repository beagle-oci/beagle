package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/beagle-oci/beagle/internal/report"
)

const verifyUsage = `beagle verify - check the signatures of an artifact, for scripts and CI

Usage:
  beagle verify [flags] <registry>/<repository>:<tag>|@<digest>
  beagle verify [flags] --context <name> <repository>:<tag>|@<digest>

Verifies every cosign and Notation signature attached to the manifest, as
the TUI does, and lists them. Like cosign verify, it succeeds if one of
them is valid and trusted: made with a key given with --key, by the signer
given with --certificate-identity(-regexp) and
--certificate-oidc-issuer(-regexp), or trusted by the Notation trust
policy. Contexts can set all of these. A valid keyless signature does not
count without an expected signer, because anyone can sign keyless; to
accept any signer, pass
  --certificate-identity-regexp '.*' --certificate-oidc-issuer-regexp '.*'

Exit status: 0 if verified, 1 if not (or the signatures could not be
read), 2 for wrong usage.

Examples:
  beagle verify --certificate-identity-regexp '^https://github.com/my-org/' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com ghcr.io/my-org/app:v1.0.0
  beagle verify --key cosign.pub localhost:5050/demo/app:v1.0.0
  beagle verify --context prod -o json library/app:1.4.2 | jq .signatures

Flags:
`

// verify runs beagle verify and returns the exit status.
func verify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	f := newFlags("beagle verify", verifyUsage, stderr, false)
	var output string
	f.StringVar(&output, "o", report.FormatTable, "output `format`: table or json")
	f.StringVar(&output, "output", report.FormatTable, "output `format`: table or json")

	fail := func(status int, err error) int {
		fmt.Fprintln(stderr, "beagle:", err)
		return status
	}
	s, _, err := f.parse(args, stdout)
	switch {
	case errors.Is(err, errDone):
		return 0
	case errors.Is(err, errUsage), errors.As(err, new(flagError)):
		return fail(2, err)
	case err != nil:
		return fail(1, err)
	}
	if output != report.FormatTable && output != report.FormatJSON {
		return fail(2, fmt.Errorf("unknown output format %q, use table or json", output))
	}
	// A context's no-verify is for browsing; such a context sets nothing
	// else about verification (see config), so the defaults apply.
	s.verify.disabled = false

	cctx, cancel := context.WithTimeout(ctx, connectTimeout)
	opts, err := connect(cctx, s)
	cancel()
	if err != nil {
		return fail(1, err)
	}
	repo := opts.Client.NormalizeRepository(opts.Repository)
	if repo == "" || opts.Reference == "" {
		return fail(2, errors.New("name a tag or digest, e.g. beagle verify <registry>/<repository>:<tag>"))
	}
	ref := opts.Reference
	src := report.Source{Client: opts.Client, Verifier: opts.Verifier}
	res, err := report.Verify(ctx, src, repo, ref)
	if err != nil {
		return fail(1, fmt.Errorf("%s%s%s: %w", repo, refSeparator(ref), ref, err))
	}
	if res.Warning != "" {
		fmt.Fprintln(stderr, "beagle: warning:", res.Warning)
	}
	if output == report.FormatJSON {
		err = report.WriteJSON(stdout, res)
	} else {
		err = report.WriteVerifyResult(stdout, res)
	}
	switch {
	case err != nil:
		return fail(1, err)
	case !res.Verified:
		return 1
	}
	return 0
}
