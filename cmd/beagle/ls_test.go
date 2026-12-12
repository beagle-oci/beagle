package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/oci"
	"github.com/beagle-oci/beagle/internal/oci/ocitest"
	"github.com/beagle-oci/beagle/internal/sigverify/sigtest"
)

func runList(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	status := list(context.Background(), args, &stdout, &stderr)
	return status, stdout.String(), stderr.String()
}

func TestListUsage(t *testing.T) {
	isolate(t)
	if status, _, errOut := runList(t, "-h"); status != 0 || !strings.Contains(errOut, "beagle ls - print") || !strings.Contains(errOut, "-sort") {
		t.Fatalf("-h: %d %q", status, errOut)
	}
	if status, out, _ := runList(t, "--version"); status != 0 || !strings.Contains(out, "beagle dev") {
		t.Fatalf("--version: %d %q", status, out)
	}
	for _, args := range [][]string{
		{"--bogus", "localhost:1"},
		{"-o", "yaml", "localhost:1"},
		{"--sort", "newest", "localhost:1"},
		{"--limit", "-1", "localhost:1"},
		{"a", "b"},
		{},
	} {
		if status, _, errOut := runList(t, args...); status != 2 || errOut == "" {
			t.Errorf("%q: status %d, stderr %q", args, status, errOut)
		}
	}
	if status, _, errOut := runList(t, "localhost:1"); status != 1 || !strings.Contains(errOut, "cannot reach registry") {
		t.Errorf("no registry: %d %q", status, errOut)
	}
}

func TestListRegistry(t *testing.T) {
	isolate(t)
	r := ocitest.New()
	f := ocitest.Seed(r)
	r.Tag(f.Repo, "gone", digest.Digest("sha256:"+strings.Repeat("0", 64)))
	host := r.Start(t)

	status, out, errOut := runList(t, host)
	if status != 0 || out != "REPOSITORY\ndemo/app\ndemo/chart\n" || errOut != "" {
		t.Fatalf("repositories: %d %q %q", status, out, errOut)
	}

	// Flags may follow the target. A tag that cannot be read fails the run,
	// but the others are listed.
	status, out, errOut = runList(t, host+"/demo/app", "--no-verify", "--sort", "version")
	if status != 1 || errOut != "beagle: "+host+"/demo/app:gone: not found\n" {
		t.Fatalf("tags: %d %q", status, errOut)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "TAG ") || !strings.HasPrefix(lines[1], "v1.0.0 ") ||
		!strings.Contains(lines[1], "cosign") || !strings.Contains(lines[1], "linux/amd64, linux/arm64") || !strings.Contains(lines[2], "error: ") {
		t.Fatalf("tags:\n%s", out)
	}

	status, out, _ = runList(t, "-o", "json", "--no-verify", "--limit", "1", "--all", "--sort", "name", "--", host+"/demo/app")
	var tags []map[string]any
	if err := json.Unmarshal([]byte(out), &tags); status != 1 || err != nil || len(tags) != 1 || tags[0]["tag"] != "gone" {
		t.Fatalf("json: %d %v %s", status, err, out)
	}

	status, out, _ = runList(t, "--no-verify", host+"/demo/app:v1.0.0")
	if status != 0 || !strings.Contains(out, "Kind:          index") || !strings.Contains(out, "linux/arm64  image") {
		t.Fatalf("manifest: %d\n%s", status, out)
	}
	status, out, _ = runList(t, "--no-verify", "-o", "json", host+"/demo/app@"+f.AMD64.Digest.String())
	var m struct {
		Kind       string
		Signatures []string
		Entries    []struct{ Name string }
	}
	if err := json.Unmarshal([]byte(out), &m); status != 0 || err != nil || m.Kind != "image" || len(m.Entries) != 2 || m.Signatures[0] != "notation" {
		t.Fatalf("manifest json: %d %v %s", status, err, out)
	}
	if status, _, errOut := runList(t, "--no-verify", host+"/demo/app:nope"); status != 1 || !strings.Contains(errOut, "beagle: demo/app:nope: ") {
		t.Errorf("missing tag: %d %q", status, errOut)
	}
	if status, _, errOut := runList(t, "--no-verify", host+"/no/such"); status != 1 || !strings.Contains(errOut, "beagle: no/such: ") {
		t.Errorf("missing repository: %d %q", status, errOut)
	}

	r.Catalog = false
	if status, _, errOut := runList(t, host); status != 1 || !strings.Contains(errOut, "name a repository: beagle ls "+host+"/<repository>") {
		t.Errorf("no catalog: %d %q", status, errOut)
	}
}

func TestListVerified(t *testing.T) {
	isolate(t)
	r := ocitest.New()
	s, err := sigtest.New()
	if err != nil {
		t.Fatal(err)
	}
	img := ocitest.PushImage(r, "signed/app", "v1")
	bundle, err := s.SignImage(img.Digest, "alice@example.com", "https://issuer.example")
	if err != nil {
		t.Fatal(err)
	}
	const bundleType = "application/vnd.dev.sigstore.bundle.v0.3+json"
	ocitest.PushArtifact(r, "signed/app", img, bundleType,
		map[string]string{oci.AnnotationSigstoreContent: "dsse-envelope", oci.AnnotationSigstorePredicateType: oci.PredicateCosignSign},
		bundleType, string(bundle))
	host := r.Start(t)
	rootJSON, err := s.TrustedRootJSON()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "trusted_root.json")
	if err := os.WriteFile(root, rootJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	status, out, _ := runList(t, "--sigstore-root", root, "--certificate-identity", "alice@example.com", "--certificate-oidc-issuer", "https://issuer.example", host+"/signed/app")
	if status != 0 || !strings.Contains(out, "verified (cosign)") {
		t.Fatalf("verified: %d\n%s", status, out)
	}
	status, out, _ = runList(t, "-o", "json", "--sigstore-root", root, "--certificate-identity", "bob@example.com", "--certificate-oidc-issuer", "https://issuer.example", host+"/signed/app")
	var tags []struct {
		Verification struct{ Status, Signer, Expected string }
	}
	if err := json.Unmarshal([]byte(out), &tags); status != 0 || err != nil || tags[0].Verification.Status != "untrusted" || tags[0].Verification.Signer != "alice@example.com" {
		t.Fatalf("untrusted: %d %v %s", status, err, out)
	}
}

func TestListHarbor(t *testing.T) {
	isolate(t)
	r := ocitest.New()
	r.Harbor = &ocitest.HarborAPI{Version: "v2.12.2"}
	ocitest.Seed(r)
	ocitest.PushImage(r, "tools/cli", "v1")
	host := r.Start(t)

	status, out, _ := runList(t, "--no-verify", host)
	if status != 0 || !strings.Contains(out, "VISIBILITY") || !strings.Contains(out, "demo/chart") || !strings.Contains(out, "tools/cli") {
		t.Fatalf("all projects: %d\n%s", status, out)
	}
	status, out, _ = runList(t, "--no-verify", host+"/tools/")
	if status != 0 || strings.Contains(out, "demo/") || !strings.Contains(out, "tools/cli") {
		t.Fatalf("project tools: %d\n%s", status, out)
	}
	status, out, _ = runList(t, "--no-verify", host+"/tools/cli")
	if status != 0 || !strings.HasPrefix(out, "TAG ") || !strings.Contains(out, "v1 ") {
		t.Fatalf("tags: %d\n%s", status, out)
	}
}

func TestListDockerHub(t *testing.T) {
	isolate(t)
	r := ocitest.New()
	m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest}
	m.SchemaVersion = 2
	for _, repo := range []string{"library/nginx", "bitnami/redis", "bitnami/kafka"} {
		r.PushManifest(repo, "latest", ocispec.MediaTypeImageManifest, m)
	}
	host := r.Start(t)
	hub := &ocitest.Hub{Registry: r, Pulls: map[string]int64{"bitnami/redis": 1234}}
	api := hub.Start(t)
	oldHost, oldAPI := dockerHubHost, dockerHubAPI
	dockerHubHost, dockerHubAPI = host, api
	t.Cleanup(func() { dockerHubHost, dockerHubAPI = oldHost, oldAPI })

	status, out, _ := runList(t, "--no-verify", host+"/bitnami/")
	if status != 0 || !strings.Contains(out, "bitnami/kafka") || !strings.Contains(out, "1234") {
		t.Fatalf("namespace: %d\n%s", status, out)
	}
	// Anonymous users see the first pages only: a warning, not a failure.
	hub.PageSize, hub.AnonymousPages = 1, 1
	status, out, errOut := runList(t, "--no-verify", host+"/bitnami/")
	if status != 0 || strings.Count(out, "bitnami/") != 1 || !strings.HasPrefix(errOut, "beagle: warning: ") {
		t.Fatalf("incomplete: %d %q\n%s", status, errOut, out)
	}
	hub.PageSize, hub.AnonymousPages = 0, 0

	// Tag lists only resolve digests on Docker Hub.
	status, out, _ = runList(t, "--no-verify", "-o", "json", host+"/bitnami/redis")
	var tags []map[string]any
	if err := json.Unmarshal([]byte(out), &tags); status != 0 || err != nil || len(tags) != 1 || tags[0]["digest"] == nil || tags[0]["created"] != nil {
		t.Fatalf("tags: %d %v %s", status, err, out)
	}
}
