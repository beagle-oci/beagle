package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/oci"
)

const pullUsage = `beagle pull - save an artifact as an OCI image layout

Usage:
  beagle pull [flags] <registry>/<repository>:<tag>|@<digest>
  beagle pull [flags] --context <name> <repository>:<tag>|@<digest>

Copies the manifest with everything it references and, unless
--no-referrers, what is attached to it (signatures, SBOMs, attestations,
also as cosign's legacy tags) into an OCI image layout: a directory that
oras, skopeo, crane and other tools read, e.g.
  oras cp --from-oci-layout app-v1.0.0:v1.0.0 <registry>/<repository>:v1.0.0
  skopeo copy oci:app-v1.0.0:v1.0.0 docker-daemon:app:v1.0.0
Every blob is checked against its digest before it is stored. An existing
layout is added to; beagle writes into no other directory that has files.

Exit status: 0 if everything was saved, 1 if not, 2 for wrong usage.

Examples:
  beagle pull ghcr.io/oras-project/oras:v1.2.0
  beagle pull -o kube-apiserver --platform linux/arm64 registry.k8s.io/kube-apiserver:v1.32.0

Flags:
`

// pull runs beagle pull and returns the exit status.
func pull(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	f := newFlags("beagle pull", pullUsage, stderr, true)
	var output string
	f.StringVar(&output, "o", "", "write the layout to this `dir` (default <name>-<tag> in the working directory)")
	f.StringVar(&output, "output", "", "write the layout to this `dir` (default <name>-<tag> in the working directory)")
	platformFlag := f.String("platform", "", "copy only this `platform` of an index, e.g. linux/arm64")
	noReferrers := f.Bool("no-referrers", false, "leave out signatures, SBOMs and other attachments")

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
	var platform *ocispec.Platform
	if *platformFlag != "" {
		if platform, err = parsePlatform(*platformFlag); err != nil {
			return fail(2, err)
		}
	}

	cctx, cancel := context.WithTimeout(ctx, connectTimeout)
	opts, err := connect(cctx, s)
	cancel()
	if err != nil {
		return fail(1, err)
	}
	repo := opts.Client.NormalizeRepository(opts.Repository)
	if repo == "" || opts.Reference == "" {
		return fail(2, errors.New("name a tag or digest, e.g. beagle pull <registry>/<repository>:<tag>"))
	}
	ref := opts.Reference
	dir := output
	if dir == "" {
		dir = layoutName(repo, ref)
	}
	if dir, err = filepath.Abs(dir); err != nil {
		return fail(1, err)
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
	defer stop()
	created, err := oci.PrepareLayout(dir)
	if err != nil {
		return fail(1, err)
	}
	var n atomic.Int64
	stopProgress := showProgress(stderr, repo+refSeparator(ref)+ref, &n)
	res, err := opts.Client.SaveLayout(ctx, repo, ref, dir, oci.LayoutOptions{Platform: platform, Referrers: !*noReferrers, Progress: &n})
	stopProgress()
	if err != nil {
		if created {
			os.RemoveAll(dir)
		}
		if ctx.Err() != nil {
			err = errors.New("interrupted, nothing saved")
		}
		return fail(1, err)
	}
	for _, w := range res.Warnings {
		fmt.Fprintln(stderr, "beagle: warning:", w)
	}
	what := fmt.Sprintf("%s%s%s (%s)", repo, refSeparator(ref), ref, res.Root.Digest)
	switch {
	case *noReferrers:
	case res.Referrers == 1:
		what += " with 1 attachment"
	default:
		what += fmt.Sprintf(" with %d attachments", res.Referrers)
	}
	fmt.Fprintf(stdout, "Saved %s to %s, %s read\n", what, dir, humanBytes(n.Load()))
	return 0
}

// layoutName is the default directory for a layout: the repository's last
// name with the tag or a short digest.
func layoutName(repo, ref string) string {
	name := path.Base(repo) + "-" + ref
	if alg, enc, ok := strings.Cut(ref, ":"); ok && len(enc) > 12 {
		name = path.Base(repo) + "-" + alg + "-" + enc[:12]
	}
	return name
}

// parsePlatform reads os/arch[/variant].
func parsePlatform(s string) (*ocispec.Platform, error) {
	parts := strings.Split(s, "/")
	if len(parts) < 2 || len(parts) > 3 || slices.Contains(parts, "") {
		return nil, fmt.Errorf("platform %q: use os/arch or os/arch/variant, e.g. linux/arm64", s)
	}
	p := &ocispec.Platform{OS: parts[0], Architecture: parts[1]}
	if len(parts) == 3 {
		p.Variant = parts[2]
	}
	return p, nil
}

// showProgress writes the bytes read to stderr while saving, if stderr is a
// terminal; the returned function ends it.
func showProgress(stderr io.Writer, what string, n *atomic.Int64) func() {
	if f, ok := stderr.(*os.File); ok {
		if fi, err := f.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			return progressLine(f, what, n, 200*time.Millisecond)
		}
	}
	return func() {}
}

// progressLine rewrites one line of w every interval until stopped, then
// clears it.
func progressLine(w io.Writer, what string, n *atomic.Int64, interval time.Duration) func() {
	done, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		tick := time.NewTicker(interval)
		defer tick.Stop()
		for {
			select {
			case <-done:
				fmt.Fprint(w, "\r\x1b[K")
				return
			case <-tick.C:
				fmt.Fprintf(w, "\r\x1b[Ksaving %s · %s", what, humanBytes(n.Load()))
			}
		}
	}()
	return func() {
		close(done)
		<-finished
	}
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
