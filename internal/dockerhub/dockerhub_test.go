package dockerhub_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/dockerhub"
	"github.com/beagle-oci/beagle/internal/meta"
	"github.com/beagle-oci/beagle/internal/oci/ocitest"
)

func TestTags(t *testing.T) {
	r := ocitest.New()
	m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest}
	m.SchemaVersion = 2
	for _, tag := range []string{"1.25", "1.26", "1.27", "latest"} {
		r.PushManifest("library/nginx", tag, ocispec.MediaTypeImageManifest, m)
	}
	pushed := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	pulled := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	hub := &ocitest.Hub{
		Registry:  r,
		PushTimes: map[string]time.Time{"library/nginx:1.27": pushed},
		PullTimes: map[string]time.Time{"library/nginx:1.27": pulled},
		PageSize:  3, // forces a second page
	}
	c := dockerhub.New(nil)
	c.BaseURL = hub.Start(t)

	// "nginx" maps to library/nginx; the 4 tags span two pages.
	infos, err := c.Tags(context.Background(), "nginx")
	if err != nil {
		t.Fatal(err)
	}
	if len(infos) != 4 {
		t.Fatalf("got %d tags: %v", len(infos), infos)
	}
	if got := infos["1.27"]; !got.Pushed.Equal(pushed) || !got.Pulled.Equal(pulled) || got.Digest == "" {
		t.Fatalf("1.27 = %+v", got)
	}
	if got := infos["latest"]; !got.Pulled.IsZero() {
		t.Fatalf("latest should never have been pulled: %+v", got)
	}

	if _, err := c.Tags(context.Background(), "nobody/missing"); err == nil {
		t.Fatal("expected an error for a missing repository")
	}
}

// hubRegistry holds the namespace bitnami (redis, nginx and a private
// repository) and library/nginx.
func hubRegistry(t *testing.T) (*ocitest.Hub, string) {
	t.Helper()
	r := ocitest.New()
	m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest}
	m.SchemaVersion = 2
	for _, repo := range []string{"bitnami/redis", "bitnami/nginx", "bitnami/internal", "library/nginx"} {
		r.PushManifest(repo, "latest", ocispec.MediaTypeImageManifest, m)
	}
	hub := &ocitest.Hub{
		Registry: r, Username: "Andreas", Secret: "dckr_pat_test", Private: []string{"bitnami/internal"},
		Descriptions: map[string]string{"bitnami/redis": "Bitnami container image for Redis"},
		Pulls:        map[string]int64{"bitnami/redis": 1_234_567_890},
		Stars:        map[string]int{"bitnami/redis": 321},
		PushTimes:    map[string]time.Time{"bitnami/redis:latest": time.Date(2026, 11, 30, 8, 0, 0, 0, time.UTC)},
	}
	return hub, hub.Start(t)
}

func names(repos []meta.Repository) string {
	var out []string
	for _, r := range repos {
		out = append(out, r.Name)
	}
	return strings.Join(out, " ")
}

func TestRepositories(t *testing.T) {
	hub, base := hubRegistry(t)
	ctx := context.Background()
	c := dockerhub.New(nil)
	c.BaseURL = base

	// Anonymous: public repositories, by name, over two pages.
	hub.PageSize = 1
	repos, err := c.Repositories(ctx, "Bitnami")
	if err != nil {
		t.Fatal(err)
	}
	if got := names(repos); got != "bitnami/nginx bitnami/redis" {
		t.Fatalf("anonymous: %s", got)
	}
	redis := repos[1]
	if redis.Visibility != "public" || redis.Pulls != 1_234_567_890 || redis.Stars != 321 ||
		redis.Description != "Bitnami container image for Redis" || redis.Updated.Year() != 2026 {
		t.Errorf("redis: %+v", redis)
	}
	if ns, _ := c.DefaultNamespace(ctx); ns != "library" {
		t.Errorf("anonymous default namespace %q", ns)
	}
	if name, status := c.About(); name != "Docker Hub" || status != "API anonymous (public repositories)" {
		t.Errorf("About: %s %s", name, status)
	}
	if hub.Requests["POST /v2/auth/token"] != 0 {
		t.Error("anonymous client signed in")
	}

	// Signed in: private ones too, the token is fetched once.
	c.SetCredentials("Andreas", "dckr_pat_test")
	if repos, err := c.Repositories(ctx, "bitnami"); err != nil || names(repos) != "bitnami/internal bitnami/nginx bitnami/redis" {
		t.Fatalf("signed in: %s, %v", names(repos), err)
	}
	if repos, _ := c.Repositories(ctx, "bitnami"); repos[0].Visibility != "private" {
		t.Errorf("internal: %+v", repos[0])
	}
	if n := hub.Requests["POST /v2/auth/token"]; n != 1 {
		t.Errorf("signed in %d times", n)
	}
	if ns, _ := c.DefaultNamespace(ctx); ns != "andreas" {
		t.Errorf("default namespace %q", ns)
	}
	if _, status := c.About(); status != "API signed in (docker login)" {
		t.Errorf("About: %s", status)
	}

	if _, err := c.Repositories(ctx, "nobody"); err == nil || err.Error() != `no Docker Hub user or organization "nobody"` {
		t.Errorf("unknown namespace: %v", err)
	}
	if _, err := c.Repositories(ctx, "bitnami/redis"); err == nil {
		t.Error("a repository is no namespace")
	}
	hub.PageSize = 0
	c.MaxPages = 1
	if repos, _ := c.Repositories(ctx, "bitnami"); len(repos) != 3 {
		t.Errorf("one page of 100: %d", len(repos))
	}
}

func TestSignIn(t *testing.T) {
	hub, base := hubRegistry(t)
	ctx := context.Background()

	// Wrong credentials: anonymous, and the header says why.
	c := dockerhub.New(nil)
	c.BaseURL = base
	c.SetCredentials("andreas", "wrong")
	if repos, err := c.Repositories(ctx, "bitnami"); err != nil || len(repos) != 2 {
		t.Fatalf("wrong password: %d, %v", len(repos), err)
	}
	_, status := c.About()
	if status != "API anonymous, sign-in failed: docker hub API: HTTP 401: incorrect username or password" || strings.Contains(status, "wrong") {
		t.Errorf("About: %s", status)
	}

	// Docker's own sign-in stores an access token: used as it is.
	jwt := "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbmRyZWFzIn0.c2lnbmF0dXJl"
	hub.Tokens = []string{jwt}
	c.SetCredentials("andreas", jwt)
	if repos, err := c.Repositories(ctx, "bitnami"); err != nil || len(repos) != 3 {
		t.Fatalf("access token: %d, %v", len(repos), err)
	}

	// A token the API rejects later is dropped.
	hub.Tokens = nil
	if repos, err := c.Repositories(ctx, "bitnami"); err != nil || len(repos) != 2 {
		t.Fatalf("expired token: %d, %v", len(repos), err)
	}
	if _, status := c.About(); status != "API anonymous, sign-in failed: token rejected" {
		t.Errorf("About: %s", status)
	}
}

func TestExists(t *testing.T) {
	_, base := hubRegistry(t)
	ctx := context.Background()
	c := dockerhub.New(nil)
	c.BaseURL = base
	for repo, want := range map[string]bool{"nginx": true, "library/nginx": true, "bitnami": false, "bitnami/redis": true, "bitnami/internal": false} {
		if got, err := c.Exists(ctx, repo); err != nil || got != want {
			t.Errorf("Exists(%s) = %v, %v", repo, got, err)
		}
	}
	c.BaseURL = "http://127.0.0.1:1"
	if _, err := c.Exists(ctx, "nginx"); err == nil {
		t.Error("unreachable API")
	}
}

func TestForeignPaginationLink(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"next":"https://evil.example/v2/namespaces/x/repositories?page=2","results":[{"name":"a"}]}`))
	}))
	defer srv.Close()
	c := dockerhub.New(nil)
	c.BaseURL = srv.URL
	c.SetCredentials("andreas", "eyJa.b.c")
	if _, err := c.Repositories(context.Background(), "x"); err == nil || !strings.Contains(err.Error(), "unexpected pagination link") {
		t.Errorf("foreign link: %v", err)
	}
}

// Docker Hub refuses anonymous users pages past an offset: the pages read
// so far come with meta.ErrIncomplete.
func TestAnonymousPageLimit(t *testing.T) {
	hub, base := hubRegistry(t)
	ctx := context.Background()
	hub.PageSize, hub.AnonymousPages = 1, 1
	c := dockerhub.New(nil)
	c.BaseURL = base

	repos, err := c.Repositories(ctx, "bitnami")
	if !errors.Is(err, meta.ErrIncomplete) || len(repos) != 1 ||
		err.Error() != "list incomplete: Docker Hub shows anonymous users only the first 1 repositories, docker login to see all" {
		t.Fatalf("anonymous: %d repositories, %v", len(repos), err)
	}

	r := hub.Registry
	m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest}
	m.SchemaVersion = 2
	r.PushManifest("bitnami/redis", "7.4", ocispec.MediaTypeImageManifest, m)
	tags, err := c.Tags(ctx, "bitnami/redis")
	if !errors.Is(err, meta.ErrIncomplete) || len(tags) != 1 || !strings.Contains(err.Error(), "only the first 1 tags") {
		t.Fatalf("tags: %d, %v", len(tags), err)
	}

	// Signed in, all pages.
	c.SetCredentials("Andreas", "dckr_pat_test")
	if repos, err := c.Repositories(ctx, "bitnami"); err != nil || len(repos) != 3 {
		t.Fatalf("signed in: %d, %v", len(repos), err)
	}

	// A first page refused is an error, not an incomplete list.
	c = dockerhub.New(nil)
	c.BaseURL = base
	hub.AnonymousPages = 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"forbidden"}`, http.StatusForbidden)
	}))
	defer srv.Close()
	c.BaseURL = srv.URL
	if _, err := c.Repositories(ctx, "bitnami"); err == nil || errors.Is(err, meta.ErrIncomplete) {
		t.Errorf("first page: %v", err)
	}
}
