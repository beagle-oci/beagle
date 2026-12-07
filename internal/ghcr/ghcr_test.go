package ghcr

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/meta"
	"github.com/beagle-oci/beagle/internal/oci/ocitest"
)

var pushed = time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC)

// fake holds the packages of the organization acme (app, tools/cli and a
// private one) and of the users alice (who owns the token) and bob.
func fake(t *testing.T) (*ocitest.GitHub, *Client) {
	t.Helper()
	r := ocitest.New()
	push := func(repo, tag string) ocispec.Descriptor {
		cfg := r.PushBlob(repo, ocispec.MediaTypeImageConfig, []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers"}}`))
		layer := r.PushBlob(repo, ocispec.MediaTypeImageLayerGzip, []byte(repo+":"+tag))
		m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, Config: cfg, Layers: []ocispec.Descriptor{layer}}
		m.SchemaVersion = 2
		return r.PushManifest(repo, tag, ocispec.MediaTypeImageManifest, m)
	}
	push("acme/app", "v1")
	push("acme/app", "v2")
	push("acme/app", "latest")
	push("acme/app", "") // untagged
	push("acme/tools/cli", "1.0.0")
	push("acme/internal", "dev")
	push("alice/secret", "v1")
	push("alice/public", "v1")
	push("bob/hidden", "v1")
	push("bob/tool", "v3")
	g := &ocitest.GitHub{
		Registry: r, Token: "ghp_test", Login: "Alice", Orgs: []string{"acme"},
		Private:   []string{"acme/internal", "alice/secret", "bob/hidden"},
		Sources:   map[string]string{"acme/app": "acme/app"},
		PushTimes: map[string]time.Time{"acme/app:v1": pushed.Add(-48 * time.Hour), "acme/app:v2": pushed, "acme/tools/cli:1.0.0": pushed},
	}
	c := New(http.DefaultClient, "ghp_test", "docker login")
	c.BaseURL = g.Start(t)
	return g, c
}

func TestFindToken(t *testing.T) {
	env := map[string]string{"GITHUB_TOKEN": "from-actions", "GH_TOKEN": " from-gh "}
	getenv := func(k string) string { return env[k] }
	for _, tc := range []struct {
		password, token, source string
		env                     map[string]string
	}{
		{"ghp_docker", "ghp_docker", "docker login", env},
		{"", "from-gh", "GH_TOKEN", env},
		{"", "from-actions", "GITHUB_TOKEN", map[string]string{"GITHUB_TOKEN": "from-actions"}},
		{"", "", "", nil},
	} {
		env = tc.env
		if token, source := FindToken(tc.password, getenv); token != tc.token || source != tc.source {
			t.Errorf("FindToken(%q) = %q, %q; want %q, %q", tc.password, token, source, tc.token, tc.source)
		}
	}
}

func TestRepositories(t *testing.T) {
	g, c := fake(t)
	ctx := context.Background()

	repos, err := c.Repositories(ctx, "ACME")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range repos {
		names = append(names, r.Name)
	}
	if got := strings.Join(names, " "); got != "acme/app acme/internal acme/tools/cli" {
		t.Fatalf("acme: %s", got)
	}
	app := repos[0]
	if app.Visibility != "public" || app.Versions != 4 || app.Source != "acme/app" || !app.Updated.Equal(pushed) {
		t.Errorf("acme/app: %+v", app)
	}
	if repos[1].Visibility != "private" || repos[1].Source != "" {
		t.Errorf("acme/internal: %+v", repos[1])
	}

	// A user's own packages include the private ones, another user's not.
	for ns, want := range map[string]string{"alice": "alice/public alice/secret", "bob": "bob/tool"} {
		repos, err := c.Repositories(ctx, ns)
		if err != nil {
			t.Fatal(err)
		}
		names = nil
		for _, r := range repos {
			names = append(names, r.Name)
		}
		if got := strings.Join(names, " "); got != want {
			t.Errorf("%s: %s, want %s", ns, got, want)
		}
	}

	// Pages are followed; owner kinds are asked once.
	g.PageSize = 1
	if repos, err := c.Repositories(ctx, "acme"); err != nil || len(repos) != 3 {
		t.Fatalf("paged: %d repositories, %v", len(repos), err)
	}
	if n := g.Requests["/users/acme"]; n != 1 {
		t.Errorf("owner kind asked %d times", n)
	}
	c.MaxPages = 2
	if repos, _ := c.Repositories(ctx, "acme"); len(repos) != 2 {
		t.Errorf("MaxPages 2: %d repositories", len(repos))
	}

	ns, err := c.DefaultNamespace(ctx)
	if err != nil || ns != "alice" {
		t.Errorf("default namespace %q, %v", ns, err)
	}
	if _, err := c.Repositories(ctx, "nobody"); err == nil || !strings.Contains(err.Error(), `no GitHub user or organization "nobody"`) {
		t.Errorf("unknown owner: %v", err)
	}
	if _, err := c.Repositories(ctx, "acme/app"); err == nil {
		t.Error("a repository is no namespace")
	}
}

func TestTags(t *testing.T) {
	g, c := fake(t)
	ctx := context.Background()
	g.PageSize = 2

	tags, err := c.Tags(ctx, "acme/app")
	if err != nil {
		t.Fatal(err)
	}
	if len(tags) != 3 || !tags["v2"].Pushed.Equal(pushed) || !tags["v1"].Pushed.Equal(pushed.Add(-48*time.Hour)) {
		t.Fatalf("tags: %+v", tags)
	}
	if d := tags["v2"].Digest; !strings.HasPrefix(d, "sha256:") {
		t.Errorf("digest %q", d)
	}
	// Nested package names are escaped.
	if tags, err := c.Tags(ctx, "acme/tools/cli"); err != nil || !tags["1.0.0"].Pushed.Equal(pushed) {
		t.Errorf("nested: %+v, %v", tags, err)
	}
	if g.Requests["/orgs/acme/packages/container/tools%2Fcli/versions"] == 0 {
		t.Errorf("nested name not escaped: %v", g.Requests)
	}
	// Own private packages under /user, public ones of others under /users.
	if tags, err := c.Tags(ctx, "alice/secret"); err != nil || len(tags) != 1 {
		t.Errorf("own private: %+v, %v", tags, err)
	}
	if tags, err := c.Tags(ctx, "bob/tool"); err != nil || len(tags) != 1 {
		t.Errorf("other user: %+v, %v", tags, err)
	}
	if _, err := c.Tags(ctx, "bob/hidden"); err == nil {
		t.Error("another user's private package")
	}
	if _, err := c.Tags(ctx, "app"); err == nil {
		t.Error("no owner")
	}

	// A token of a GitHub App has no user: users' packages go via /users.
	g.Login = ""
	c2 := New(http.DefaultClient, "ghp_test", "GITHUB_TOKEN")
	c2.BaseURL = c.BaseURL
	if tags, err := c2.Tags(ctx, "bob/tool"); err != nil || len(tags) != 1 {
		t.Errorf("app token: %+v, %v", tags, err)
	}
	if _, err := c2.DefaultNamespace(ctx); err == nil {
		t.Error("app token has no user")
	}
}

func TestErrors(t *testing.T) {
	g, c := fake(t)
	ctx := context.Background()

	none := New(nil, "", "")
	if _, err := none.Repositories(ctx, "acme"); !errors.Is(err, meta.ErrNoCredentials) {
		t.Errorf("no token: %v", err)
	}
	if _, err := none.Tags(ctx, "acme/app"); !errors.Is(err, ErrNoToken) {
		t.Errorf("no token: %v", err)
	}
	if _, err := none.DefaultNamespace(ctx); !errors.Is(err, ErrNoToken) {
		t.Errorf("no token: %v", err)
	}
	if none.HasToken() || !c.HasToken() {
		t.Error("HasToken")
	}
	if name, status := none.About(); name != "GitHub" || status != "no token, packages not listed" {
		t.Errorf("About without token: %s %s", name, status)
	}
	if _, status := c.About(); status != "packages API (token from docker login)" {
		t.Errorf("About: %s", status)
	}

	bad := New(nil, "ghp_wrong", "docker login")
	bad.BaseURL = c.BaseURL
	_, err := bad.Repositories(ctx, "acme")
	if err == nil || err.Error() != "GitHub rejected the token from docker login: Bad credentials" || strings.Contains(err.Error(), "ghp_wrong") {
		t.Errorf("bad token: %v", err)
	}

	g.Scopes = "repo, read:org"
	if _, err := c.Repositories(ctx, "acme"); err == nil || err.Error() != "the GitHub token from docker login lacks the read:packages scope" {
		t.Errorf("scope: %v", err)
	}
	g.Scopes = ""

	// The token never follows a pagination link to another host.
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", `<https://evil.example/steal?page=2>; rel="next"`)
		_, _ = w.Write([]byte(`[]`))
	}))
	defer evil.Close()
	c.BaseURL = evil.URL
	c.owners = map[string]bool{"acme": true}
	if _, err := c.Repositories(ctx, "acme"); err == nil || !strings.Contains(err.Error(), "unexpected pagination link") {
		t.Errorf("foreign link: %v", err)
	}

	// Other errors pass on GitHub's message.
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream trouble", http.StatusBadGateway)
	}))
	defer broken.Close()
	c.BaseURL = broken.URL
	if _, err := c.Tags(ctx, "acme/app"); err == nil || err.Error() != "GitHub API: HTTP 502: upstream trouble" {
		t.Errorf("502: %v", err)
	}
}

func TestNextLink(t *testing.T) {
	for header, want := range map[string]string{
		`<https://api.github.com/x?page=2>; rel="next", <https://api.github.com/x?page=5>; rel="last"`: "https://api.github.com/x?page=2",
		`<https://api.github.com/x?page=1>; rel="prev", <https://api.github.com/x?page=3>; rel="next"`: "https://api.github.com/x?page=3",
		`<https://api.github.com/x?page=1>; rel="first"`:                                               "",
		"": "",
	} {
		if got := nextLink(header); got != want {
			t.Errorf("nextLink(%q) = %q, want %q", header, got, want)
		}
	}
}
