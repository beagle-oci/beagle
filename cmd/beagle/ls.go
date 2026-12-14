package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/beagle-oci/beagle/internal/config"
	"github.com/beagle-oci/beagle/internal/oci"
	"github.com/beagle-oci/beagle/internal/report"
)

const lsUsage = `beagle ls - print what beagle shows, for scripts

Usage:
  beagle ls [flags] <registry>                       repositories
  beagle ls [flags] <registry>/<namespace>/          repositories of a namespace or Harbor project
  beagle ls [flags] <registry>/<repository>          tags
  beagle ls [flags] <registry>/<repository>:<tag>    a manifest and its platforms or layers
  beagle ls [flags] --context <name> [<repository>[:<tag>|@<digest>]]

Tags come with digest, kind, signatures (verified like in the TUI, unless
--no-verify), attachments, build time and what Harbor, Docker Hub or GHCR
report. On Docker Hub, tag lists only resolve digests, because reading
manifests counts against its pull rate limit.

Exit status: 0 if everything was read, 1 if something could not be (the
rest is printed), 2 for wrong usage.

Examples:
  beagle ls ghcr.io/oras-project/oras --sort version --limit 5
  beagle ls -o json registry.k8s.io/kube-apiserver:v1.32.0
  beagle ls -o json localhost:5050/demo/app | jq -r '.[] | select(.verification.status != "verified") | .tag'

Flags:
`

// list runs beagle ls and returns the exit status.
func list(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	f := newFlags("beagle ls", lsUsage, stderr, true)
	var output string
	f.StringVar(&output, "o", report.FormatTable, "output `format`: table or json")
	f.StringVar(&output, "output", report.FormatTable, "output `format`: table or json")
	all := f.Bool("all", false, "include the sha256-* tags of cosign and the referrers fallback")
	sortBy := f.String("sort", report.SortRegistry, "order tags by `order`: registry, version (highest first) or name")
	limit := f.Int("limit", 0, "list at most `n` repositories or tags (after sorting); 0 lists all")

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
	if !slices.Contains([]string{report.SortRegistry, report.SortVersion, report.SortName}, *sortBy) {
		return fail(2, fmt.Errorf("unknown sort order %q, use registry, version or name", *sortBy))
	}
	if *limit < 0 {
		return fail(2, errors.New("--limit must not be negative"))
	}

	cctx, cancel := context.WithTimeout(ctx, connectTimeout)
	opts, err := connect(cctx, s)
	cancel()
	if err != nil {
		return fail(1, err)
	}
	src := report.Source{
		Client: opts.Client, Harbor: opts.Harbor, Meta: opts.Metadata, Lister: opts.Lister, Verifier: opts.Verifier,
		PullLimited: opts.Client.Host() == dockerHubHost,
	}
	repo := opts.Client.NormalizeRepository(opts.Repository)
	_, target, _ := config.ParseTarget(s.target)

	l := lister{stdout: stdout, stderr: stderr, json: output == report.FormatJSON}
	switch {
	case opts.Reference != "":
		return l.manifest(ctx, src, repo, opts.Reference)
	case opts.Harbor != nil && strings.HasSuffix(target, "/"):
		// harbor.example.com/library/ names the project library.
		return l.repositories(ctx, src, strings.TrimSuffix(target, "/"), *limit)
	case repo != "":
		return l.tags(ctx, src, repo, report.TagOptions{All: *all, Sort: *sortBy, Limit: *limit})
	}
	return l.repositories(ctx, src, opts.Namespace, *limit)
}

// lister prints the results of beagle ls.
type lister struct {
	stdout, stderr io.Writer
	json           bool
	status         int
}

func (l *lister) warn(format string, args ...any) {
	fmt.Fprintf(l.stderr, "beagle: warning: "+format+"\n", args...)
}

func (l *lister) error(format string, args ...any) {
	fmt.Fprintf(l.stderr, "beagle: "+format+"\n", args...)
	l.status = 1
}

func (l *lister) write(v any, table func(io.Writer) error) int {
	var err error
	if l.json {
		err = report.WriteJSON(l.stdout, v)
	} else {
		err = table(l.stdout)
	}
	if err != nil {
		l.error("%v", err)
	}
	return l.status
}

func (l *lister) repositories(ctx context.Context, src report.Source, namespace string, limit int) int {
	repos, err := report.Repositories(ctx, src, namespace, limit)
	switch {
	case errors.Is(err, oci.ErrCatalogUnavailable):
		l.error("%v; name a repository: beagle ls %s/<repository>", err, src.Client.Host())
		return l.status
	case repos == nil && err != nil:
		l.error("%v", err)
		return l.status
	case err != nil:
		l.warn("%v", err)
	}
	if repos == nil {
		repos = []report.Repository{}
	}
	return l.write(repos, func(w io.Writer) error { return report.WriteRepositories(w, repos) })
}

func (l *lister) tags(ctx context.Context, src report.Source, repo string, opts report.TagOptions) int {
	tags, err := report.Tags(ctx, src, repo, opts)
	switch {
	case tags == nil && err != nil:
		l.error("%s: %v", repo, err)
		return l.status
	case err != nil:
		l.warn("%v", err)
	}
	for _, t := range tags {
		ref := repo + ":" + t.Name
		switch {
		case t.Error != "" && strings.Contains(t.Error, ref):
			l.error("%s", t.Error) // registry errors name the reference
		case t.Error != "":
			l.error("%s: %s", ref, t.Error)
		case t.Warning != "":
			l.warn("%s: %s", ref, t.Warning)
		}
	}
	if tags == nil {
		tags = []report.Tag{}
	}
	return l.write(tags, func(w io.Writer) error { return report.WriteTags(w, tags) })
}

func (l *lister) manifest(ctx context.Context, src report.Source, repo, ref string) int {
	m, err := report.ReadManifest(ctx, src, repo, ref)
	if err != nil {
		l.error("%s: %v", repo+refSeparator(ref)+ref, err)
		return l.status
	}
	if m.Warning != "" {
		l.warn("%s", m.Warning)
	}
	return l.write(m, func(w io.Writer) error { return report.WriteManifest(w, m) })
}

func refSeparator(ref string) string {
	if strings.Contains(ref, ":") {
		return "@"
	}
	return ":"
}
