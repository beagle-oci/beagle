package ocitest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Hub is a fake of the Docker Hub API backed by a Registry: the tags of a
// repository (GET /v2/namespaces/{ns}/repositories/{name}/tags), the
// repositories of a namespace (GET /v2/namespaces/{ns}/repositories), one
// repository, and signing in (POST /v2/auth/token).
type Hub struct {
	Registry *Registry
	// PushTimes and PullTimes are keyed by "namespace/name:tag". Missing pull
	// times are reported as null (never pulled).
	PushTimes map[string]time.Time
	PullTimes map[string]time.Time
	// PageSize overrides the requested page size to test pagination.
	PageSize int
	// Username and Secret sign in; Tokens are other bearer tokens the API
	// accepts (like the access token of Docker's own sign-in).
	Username, Secret string
	Tokens           []string
	// Private repositories ("namespace/name") are visible only signed in.
	Private []string
	// Descriptions, Pulls and Stars of repositories ("namespace/name").
	Descriptions map[string]string
	Pulls        map[string]int64
	Stars        map[string]int
	// AnonymousPages limits anonymous lists to that many pages, like Docker
	// Hub's pagination offset limit; 0 means no limit.
	AnonymousPages int
	// Requests counts the requests by method and path.
	Requests map[string]int
}

// Start serves the fake Hub API until the test ends and returns its base URL.
func (h *Hub) Start(t testing.TB) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL
}

func hubError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": msg})
}

// issued is the token the fake hands out for Username and Secret.
const issued = "hub-access-token"

// ServeHTTP implements the endpoints with page/page_size pagination and
// absolute "next" links.
func (h *Hub) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	h.Registry.mu.Lock()
	if h.Requests == nil {
		h.Requests = map[string]int{}
	}
	h.Requests[req.Method+" "+req.URL.Path]++
	h.Registry.mu.Unlock()

	if req.Method == http.MethodPost && req.URL.Path == "/v2/auth/token" {
		var in struct{ Identifier, Secret string }
		if err := json.NewDecoder(req.Body).Decode(&in); err != nil || h.Username == "" || in.Identifier != h.Username || in.Secret != h.Secret {
			hubError(w, http.StatusUnauthorized, "incorrect username or password")
			return
		}
		writeJSON(w, "application/json", map[string]string{"access_token": issued})
		return
	}
	signedIn := false
	if a := req.Header.Get("Authorization"); a != "" {
		token, ok := strings.CutPrefix(a, "Bearer ")
		if !ok || (token != issued || h.Username == "") && !slices.Contains(h.Tokens, token) {
			hubError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		signedIn = true
	}
	visible := func(repo string) bool { return signedIn || !slices.Contains(h.Private, repo) }
	if page, _ := h.page(req); !signedIn && h.AnonymousPages > 0 && page > h.AnonymousPages {
		hubError(w, http.StatusForbidden, "pagination offset too large for anonymous requests; sign in to page further")
		return
	}

	parts := strings.Split(strings.Trim(req.URL.Path, "/"), "/")
	if req.Method != http.MethodGet || len(parts) < 4 || parts[0] != "v2" || parts[1] != "namespaces" || parts[3] != "repositories" {
		hubError(w, http.StatusNotFound, "unknown endpoint")
		return
	}
	switch {
	case len(parts) == 4:
		h.repositories(w, req, parts[2], visible)
	case len(parts) == 5:
		repo := parts[2] + "/" + parts[4]
		h.Registry.mu.Lock()
		_, ok := h.Registry.repos[repo]
		h.Registry.mu.Unlock()
		if !ok || !visible(repo) {
			hubError(w, http.StatusNotFound, "object not found")
			return
		}
		writeJSON(w, "application/json", h.repository(repo))
	case len(parts) == 6 && parts[5] == "tags":
		repo := parts[2] + "/" + parts[4]
		if !visible(repo) {
			hubError(w, http.StatusNotFound, "object not found")
			return
		}
		h.tags(w, req, repo)
	default:
		hubError(w, http.StatusNotFound, "unknown endpoint")
	}
}

// repository describes a repository like Docker Hub does.
func (h *Hub) repository(repo string) map[string]any {
	ns, name, _ := strings.Cut(repo, "/")
	updated := harborTime
	for key, t := range h.PushTimes {
		if strings.HasPrefix(key, repo+":") && t.After(updated) {
			updated = t
		}
	}
	return map[string]any{
		"name": name, "namespace": ns, "repository_type": "image", "status": 1,
		"description": h.Descriptions[repo], "is_private": slices.Contains(h.Private, repo),
		"star_count": h.Stars[repo], "pull_count": h.Pulls[repo],
		"last_updated": updated, "date_registered": harborTime,
	}
}

func (h *Hub) repositories(w http.ResponseWriter, req *http.Request, ns string, visible func(string) bool) {
	h.Registry.mu.Lock()
	var repos []string
	for repo := range h.Registry.repos {
		if strings.HasPrefix(repo, ns+"/") && !strings.Contains(repo[len(ns)+1:], "/") && visible(repo) {
			repos = append(repos, repo)
		}
	}
	h.Registry.mu.Unlock()
	if len(repos) == 0 {
		hubError(w, http.StatusNotFound, "object not found")
		return
	}
	sort.Strings(repos)
	page, size := h.page(req)
	start := min((page-1)*size, len(repos))
	end := min(start+size, len(repos))
	results := []map[string]any{}
	for _, repo := range repos[start:end] {
		results = append(results, h.repository(repo))
	}
	writeJSON(w, "application/json", map[string]any{"count": len(repos), "next": h.next(req, page, size, end < len(repos)), "results": results})
}

func (h *Hub) page(req *http.Request) (page, size int) {
	page, _ = strconv.Atoi(req.URL.Query().Get("page"))
	size, _ = strconv.Atoi(req.URL.Query().Get("page_size"))
	if page < 1 {
		page = 1
	}
	if size < 1 {
		size = 10
	}
	if h.PageSize > 0 {
		size = h.PageSize
	}
	return page, size
}

func (h *Hub) next(req *http.Request, page, size int, more bool) any {
	if !more {
		return nil
	}
	q := req.URL.Query()
	q.Set("page", strconv.Itoa(page+1))
	q.Set("page_size", strconv.Itoa(size))
	return fmt.Sprintf("http://%s%s?%s", req.Host, req.URL.Path, q.Encode())
}

func (h *Hub) tags(w http.ResponseWriter, req *http.Request, repo string) {
	h.Registry.mu.Lock()
	rp, ok := h.Registry.repos[repo]
	type tag struct {
		name   string
		digest string
	}
	var tags []tag
	if ok {
		for name, d := range rp.tags {
			tags = append(tags, tag{name, d.String()})
		}
	}
	h.Registry.mu.Unlock()
	if !ok {
		hubError(w, http.StatusNotFound, "object not found")
		return
	}
	sort.Slice(tags, func(i, j int) bool { return tags[i].name < tags[j].name })

	page, size := h.page(req)
	start := min((page-1)*size, len(tags))
	end := min(start+size, len(tags))

	results := []map[string]any{}
	for _, t := range tags[start:end] {
		key := repo + ":" + t.name
		push, ok := h.PushTimes[key]
		if !ok {
			push = harborTime
		}
		var pulled any
		if p, ok := h.PullTimes[key]; ok {
			pulled = p
		}
		results = append(results, map[string]any{
			"name":            t.name,
			"digest":          t.digest,
			"last_updated":    push,
			"tag_last_pushed": push,
			"tag_last_pulled": pulled,
		})
	}
	writeJSON(w, "application/json", map[string]any{"count": len(tags), "next": h.next(req, page, size, end < len(tags)), "results": results})
}
