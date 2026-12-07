package ocitest

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"
)

// GitHub is a fake of GitHub's packages API for container packages, backed
// by a Registry: the repository "owner/name" is the package "name" of owner.
// Like GitHub, it answers only requests with a token.
type GitHub struct {
	Registry *Registry
	// Token is the token the API accepts.
	Token string
	// Login is the user the token belongs to; empty for an app token.
	Login string
	// Scopes is the X-OAuth-Scopes header; "" means read:packages.
	Scopes string
	// Orgs are the owners that are organizations; other owners are users.
	Orgs []string
	// Private packages ("owner/name") are listed only to their owner (or
	// for an organization, to anyone with the token).
	Private []string
	// Sources links packages ("owner/name") to source repositories.
	Sources map[string]string
	// PushTimes are keyed by "owner/name:tag" and date the version holding
	// the tag; other versions are older.
	PushTimes map[string]time.Time
	// PageSize overrides per_page to test pagination.
	PageSize int
	// Requests counts the requests by path, to test caching.
	Requests map[string]int
}

// Start serves the fake API until the test ends and returns its base URL.
func (g *GitHub) Start(t testing.TB) string {
	t.Helper()
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	return srv.URL
}

func (g *GitHub) fail(w http.ResponseWriter, status int, msg string) {
	writeJSONStatus(w, status, map[string]any{"message": msg, "documentation_url": "https://docs.github.com/rest"})
}

func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	writeJSON(w, "application/json", v)
}

// ServeHTTP implements GET /user, /users/{owner}, the package lists of
// organizations and users and the version lists of their packages.
func (g *GitHub) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	g.Registry.mu.Lock()
	if g.Requests == nil {
		g.Requests = map[string]int{}
	}
	g.Requests[req.URL.EscapedPath()]++
	g.Registry.mu.Unlock()

	switch req.Header.Get("Authorization") {
	case "":
		g.fail(w, http.StatusUnauthorized, "Requires authentication")
		return
	case "Bearer " + g.Token:
	default:
		g.fail(w, http.StatusUnauthorized, "Bad credentials")
		return
	}
	scopes := g.Scopes
	if scopes == "" {
		scopes = "read:packages"
	}
	w.Header().Set("X-OAuth-Scopes", scopes)

	// Package names hold slashes as %2F: split the escaped path.
	var parts []string
	for _, p := range strings.Split(strings.Trim(req.URL.EscapedPath(), "/"), "/") {
		s, err := url.PathUnescape(p)
		if err != nil {
			g.fail(w, http.StatusBadRequest, "bad path")
			return
		}
		parts = append(parts, s)
	}
	switch {
	case len(parts) == 1 && parts[0] == "user":
		if g.Login == "" {
			g.fail(w, http.StatusForbidden, "Resource not accessible by integration")
			return
		}
		writeJSON(w, "application/json", map[string]any{"login": g.Login, "type": "User"})
	case len(parts) == 2 && parts[0] == "users":
		if !g.exists(parts[1]) {
			g.fail(w, http.StatusNotFound, "Not Found")
			return
		}
		kind := "User"
		if g.isOrg(parts[1]) {
			kind = "Organization"
		}
		writeJSON(w, "application/json", map[string]any{"login": parts[1], "type": kind})
	case len(parts) == 3 && parts[2] == "packages" && (parts[0] == "orgs" || parts[0] == "users"):
		if !strings.Contains(scopes, "packages") {
			w.Header().Set("X-Accepted-OAuth-Scopes", "read:packages")
			g.fail(w, http.StatusForbidden, "You need at least read:packages scope to list packages.")
			return
		}
		if (parts[0] == "orgs") != g.isOrg(parts[1]) || !g.exists(parts[1]) {
			g.fail(w, http.StatusNotFound, "Not Found")
			return
		}
		if req.URL.Query().Get("package_type") != "container" {
			g.fail(w, http.StatusBadRequest, "package_type is required")
			return
		}
		g.packages(w, req, parts[1])
	case len(parts) == 6 && parts[2] == "packages" && parts[3] == "container" && parts[5] == "versions" && (parts[0] == "orgs" || parts[0] == "users"):
		if (parts[0] == "orgs") != g.isOrg(parts[1]) {
			g.fail(w, http.StatusNotFound, "Not Found")
			return
		}
		// Of users, GitHub lists the versions of public packages here.
		g.versions(w, req, parts[1], parts[4], parts[0] == "orgs")
	case len(parts) == 5 && parts[0] == "user" && parts[1] == "packages" && parts[2] == "container" && parts[4] == "versions":
		g.versions(w, req, strings.ToLower(g.Login), parts[3], true)
	default:
		g.fail(w, http.StatusNotFound, "Not Found")
	}
}

func (g *GitHub) isOrg(owner string) bool {
	return slices.ContainsFunc(g.Orgs, func(o string) bool { return strings.EqualFold(o, owner) })
}

// exists reports whether owner is an organization, the user of the token or
// owns a repository.
func (g *GitHub) exists(owner string) bool {
	if g.isOrg(owner) || strings.EqualFold(owner, g.Login) {
		return true
	}
	return len(g.names(owner)) > 0
}

// names returns the package names of owner, sorted.
func (g *GitHub) names(owner string) []string {
	g.Registry.mu.Lock()
	defer g.Registry.mu.Unlock()
	var out []string
	for repo := range g.Registry.repos {
		if o, name, ok := strings.Cut(repo, "/"); ok && strings.EqualFold(o, owner) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// visible reports whether the token may see the package.
func (g *GitHub) visible(owner, name string) bool {
	return !slices.Contains(g.Private, owner+"/"+name) || g.isOrg(owner) || strings.EqualFold(owner, g.Login)
}

type fakeVersion struct {
	digest  digest.Digest
	tags    []string
	created time.Time
}

// versionsOf lists the manifests of a repository newest first, like GitHub.
func (g *GitHub) versionsOf(repo string) []fakeVersion {
	g.Registry.mu.Lock()
	defer g.Registry.mu.Unlock()
	rp, ok := g.Registry.repos[repo]
	if !ok {
		return nil
	}
	byDigest := map[digest.Digest]*fakeVersion{}
	for d := range rp.manifests {
		byDigest[d] = &fakeVersion{digest: d, created: harborTime.Add(-24 * time.Hour)}
	}
	for tag, d := range rp.tags {
		v, ok := byDigest[d]
		if !ok {
			continue
		}
		v.tags = append(v.tags, tag)
		if t, ok := g.PushTimes[repo+":"+tag]; ok && t.After(v.created) {
			v.created = t
		}
	}
	var out []fakeVersion
	for _, v := range byDigest {
		slices.Sort(v.tags)
		out = append(out, *v)
	}
	slices.SortFunc(out, func(a, b fakeVersion) int {
		if c := b.created.Compare(a.created); c != 0 {
			return c
		}
		return strings.Compare(a.digest.String(), b.digest.String())
	})
	return out
}

func (g *GitHub) packages(w http.ResponseWriter, req *http.Request, owner string) {
	kind := "User"
	if g.isOrg(owner) {
		kind = "Organization"
	}
	var items []any
	for _, name := range g.names(owner) {
		if !g.visible(owner, name) {
			continue
		}
		repo := strings.ToLower(owner) + "/" + name
		versions := g.versionsOf(repo)
		updated := harborTime
		if len(versions) > 0 {
			updated = versions[0].created
		}
		visibility := "public"
		if slices.Contains(g.Private, repo) {
			visibility = "private"
		}
		p := map[string]any{
			"id": len(items) + 1, "name": name, "package_type": "container",
			"owner":         map[string]any{"login": owner, "type": kind},
			"version_count": len(versions), "visibility": visibility,
			"created_at": harborTime, "updated_at": updated,
			"html_url": fmt.Sprintf("https://github.com/orgs/%s/packages/container/package/%s", owner, url.PathEscape(name)),
		}
		if src, ok := g.Sources[repo]; ok {
			p["repository"] = map[string]any{"full_name": src}
		}
		items = append(items, p)
	}
	g.page(w, req, items)
}

func (g *GitHub) versions(w http.ResponseWriter, req *http.Request, owner, name string, private bool) {
	if !g.visible(owner, name) || (!private && slices.Contains(g.Private, owner+"/"+name)) {
		g.fail(w, http.StatusNotFound, "Package not found.")
		return
	}
	versions := g.versionsOf(strings.ToLower(owner) + "/" + name)
	if versions == nil {
		g.fail(w, http.StatusNotFound, "Package not found.")
		return
	}
	var items []any
	for i, v := range versions {
		tags := v.tags
		if tags == nil {
			tags = []string{}
		}
		items = append(items, map[string]any{
			"id": i + 1, "name": v.digest.String(),
			"created_at": v.created, "updated_at": v.created,
			"metadata": map[string]any{"package_type": "container", "container": map[string]any{"tags": tags}},
		})
	}
	g.page(w, req, items)
}

// page writes one page of items with a Link header to the next one.
func (g *GitHub) page(w http.ResponseWriter, req *http.Request, items []any) {
	q := req.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	size, _ := strconv.Atoi(q.Get("per_page"))
	if page < 1 {
		page = 1
	}
	if size < 1 {
		size = 30
	}
	if g.PageSize > 0 {
		size = g.PageSize
	}
	start := min((page-1)*size, len(items))
	end := min(start+size, len(items))
	if end < len(items) {
		q.Set("page", strconv.Itoa(page+1))
		next := fmt.Sprintf("http://%s%s?%s", req.Host, req.URL.EscapedPath(), q.Encode())
		w.Header().Set("Link", fmt.Sprintf(`<%s>; rel="next", <%s>; rel="last"`, next, next))
	}
	out := items[start:end]
	if out == nil {
		out = []any{}
	}
	writeJSON(w, "application/json", out)
}
