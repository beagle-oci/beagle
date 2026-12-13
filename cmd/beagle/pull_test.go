package main

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"

	"github.com/beagle-oci/beagle/internal/oci"
	"github.com/beagle-oci/beagle/internal/oci/ocitest"
)

func runPull(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	status := pull(context.Background(), args, &stdout, &stderr)
	return status, stdout.String(), stderr.String()
}

func TestPullUsage(t *testing.T) {
	isolate(t)
	if status, _, errOut := runPull(t, "-h"); status != 0 || !strings.Contains(errOut, "beagle pull - save an artifact") || !strings.Contains(errOut, "-no-referrers") {
		t.Fatalf("-h: %d %q", status, errOut)
	}
	for _, args := range [][]string{
		{"--bogus", "localhost:1/a:b"},
		{"--platform", "linux", "localhost:1/a:b"},
		{"--platform", "linux//v8", "localhost:1/a:b"},
		{},
	} {
		if status, _, errOut := runPull(t, args...); status != 2 || errOut == "" {
			t.Errorf("%q: status %d, stderr %q", args, status, errOut)
		}
	}
	if status, _, _ := runPull(t, "localhost:1/a:b"); status != 1 {
		t.Errorf("no registry: %d", status)
	}
}

func TestPull(t *testing.T) {
	isolate(t)
	r := ocitest.New()
	f := ocitest.Seed(r)
	r.Tag(f.Repo, "gone", digest.Digest("sha256:"+strings.Repeat("0", 64)))
	host := r.Start(t)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	// The repository's name and the tag name the directory.
	status, out, errOut := runPull(t, host+"/demo/app:v1.0.0")
	want := "Saved demo/app:v1.0.0 (" + f.Index.Digest.String() + ") with 6 attachments to " + filepath.Join(dir, "app-v1.0.0") + ", "
	if status != 0 || !strings.HasPrefix(out, want) || errOut != "" {
		t.Fatalf("pull: %d %q %q", status, out, errOut)
	}
	if !oci.IsLayout(filepath.Join(dir, "app-v1.0.0")) {
		t.Fatal("no layout")
	}

	// Flags may follow the target.
	status, out, _ = runPull(t, host+"/demo/app@"+f.Index.Digest.String(), "--platform", "linux/arm64", "--no-referrers")
	want = "Saved demo/app@" + f.Index.Digest.String() + " (" + f.ARM64.Digest.String() + ") to " + filepath.Join(dir, "app-sha256-"+f.Index.Digest.Encoded()[:12]) + ", "
	if status != 0 || !strings.HasPrefix(out, want) {
		t.Fatalf("platform: %d %q", status, out)
	}

	// Other directories with files are left alone, failed saves leave none.
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if status, _, errOut := runPull(t, "-o", dir, host+"/demo/app:v1.0.0"); status != 1 || !strings.Contains(errOut, "is neither empty nor an OCI image layout") {
		t.Errorf("directory with files: %d %q", status, errOut)
	}
	if status, _, errOut := runPull(t, "-o", "gone", host+"/demo/app:gone"); status != 1 || !strings.Contains(errOut, "beagle: ") {
		t.Errorf("missing manifest: %d %q", status, errOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "gone")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("gone left behind: %v", err)
	}
	if status, _, errOut := runPull(t, host+"/demo/app"); status != 2 || !strings.Contains(errOut, "name a tag or digest") {
		t.Errorf("no tag: %d %q", status, errOut)
	}
	if status, _, _ := runPull(t, "--platform", "windows/amd64", "-o", "win", host+"/demo/app:v1.0.0"); status != 1 {
		t.Errorf("missing platform: %d", status)
	}
}

func TestParsePlatformAndNames(t *testing.T) {
	p, err := parsePlatform("linux/arm/v7")
	if err != nil || p.OS != "linux" || p.Architecture != "arm" || p.Variant != "v7" {
		t.Errorf("parsePlatform: %+v %v", p, err)
	}
	if got := layoutName("library/nginx", "1.27"); got != "nginx-1.27" {
		t.Errorf("layoutName: %s", got)
	}
	for n, want := range map[int64]string{0: "0 B", 1536: "1.5 KiB", 3 << 30: "3.0 GiB"} {
		if got := humanBytes(n); got != want {
			t.Errorf("humanBytes(%d) = %s", n, got)
		}
	}
}

func TestProgressLine(t *testing.T) {
	var buf syncBuffer
	var n atomic.Int64
	n.Store(2048)
	stop := progressLine(&buf, "demo/app:v1", &n, time.Millisecond)
	time.Sleep(20 * time.Millisecond)
	stop()
	if out := buf.String(); !strings.Contains(out, "\r\x1b[Ksaving demo/app:v1 · 2.0 KiB") || !strings.HasSuffix(out, "\r\x1b[K") {
		t.Errorf("progress: %q", out)
	}
	var plain bytes.Buffer
	showProgress(&plain, "x", &n)()
	if plain.Len() != 0 {
		t.Errorf("progress on a pipe: %q", plain.String())
	}
}

// syncBuffer is a bytes.Buffer for one writer and one reader.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
