// Package ghcr reads what the GitHub Container Registry (ghcr.io) does not
// tell through the registry API from GitHub's packages API: the packages of a
// user or an organization, and when each tag was pushed. The API needs a
// personal access token (classic) with the read:packages scope, even for
// public packages.
package ghcr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/beagle-oci/beagle/internal/meta"
)

const (
	// Host is the registry the packages API describes.
	Host = "ghcr.io"
	// DefaultBaseURL is the GitHub API endpoint.
	DefaultBaseURL = "https://api.github.com"
)

// ErrNoToken is returned without a token: GitHub lists packages only to
// authenticated users. The message is shown as it is, over three lines.
//
//nolint:staticcheck // ST1005: a message for the user, not for wrapping
var ErrNoToken = fmt.Errorf("%w: GitHub lists packages only with a token.\n"+
	"Run docker login ghcr.io with a personal access token (classic)\n"+
	"that has the read:packages scope, or set GITHUB_TOKEN.", meta.ErrNoCredentials)

// Client is a read-only GitHub packages API client for container packages.
type Client struct {
	BaseURL   string
	HTTP      *http.Client
	UserAgent string
	// MaxPages caps pagination (100 packages or versions per page).
	// Defaults to 20.
	MaxPages int

	token string
	// source says where the token came from: "docker login", "GITHUB_TOKEN".
	source string

	mu     sync.Mutex
	owners map[string]bool // owner (lower case) → is an organization
	login  *string         // the user the token belongs to, once asked
}

// New returns a client for api.github.com that authenticates with token
// (none if empty); source says where the token came from.
func New(httpClient *http.Client, token, source string) *Client {
	return &Client{BaseURL: DefaultBaseURL, HTTP: httpClient, token: token, source: source}
}

// FindToken picks the token for the packages API: the password stored by
// docker login ghcr.io (a personal access token), else GH_TOKEN or
// GITHUB_TOKEN like the GitHub CLI.
func FindToken(dockerPassword string, getenv func(string) string) (token, source string) {
	if dockerPassword != "" {
		return dockerPassword, "docker login"
	}
	for _, name := range []string{"GH_TOKEN", "GITHUB_TOKEN"} {
		if t := strings.TrimSpace(getenv(name)); t != "" {
			return t, name
		}
	}
	return "", ""
}

// HasToken reports whether the client has a token; without one the API
// answers nothing.
func (c *Client) HasToken() bool { return c.token != "" }

// Name implements meta.Provider.
func (c *Client) Name() string { return "GitHub" }

// Capabilities implements meta.Provider.
func (c *Client) Capabilities() meta.Capabilities { return meta.Capabilities{Pushed: true} }

// About implements meta.Lister.
func (c *Client) About() (name, status string) {
	if c.token == "" {
		return "GitHub", "no token, packages not listed"
	}
	return "GitHub", "packages API (token from " + c.source + ")"
}

type pkg struct {
	Name         string    `json:"name"`
	VersionCount int       `json:"version_count"`
	Visibility   string    `json:"visibility"`
	UpdatedAt    time.Time `json:"updated_at"`
	Repository   *struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
}

type version struct {
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	Metadata  struct {
		Container struct {
			Tags []string `json:"tags"`
		} `json:"container"`
	} `json:"metadata"`
}

// DefaultNamespace implements meta.Lister: the user the token belongs to.
func (c *Client) DefaultNamespace(ctx context.Context) (string, error) {
	if c.token == "" {
		return "", ErrNoToken
	}
	login, err := c.user(ctx)
	if err != nil {
		return "", err
	}
	return strings.ToLower(login), nil
}

// Repositories implements meta.Lister: the container packages of a user or
// an organization the token may see, as ghcr.io repositories.
func (c *Client) Repositories(ctx context.Context, namespace string) ([]meta.Repository, error) {
	if c.token == "" {
		return nil, ErrNoToken
	}
	namespace = strings.ToLower(strings.Trim(namespace, "/"))
	if namespace == "" || strings.Contains(namespace, "/") {
		return nil, fmt.Errorf("not a GitHub user or organization: %q", namespace)
	}
	org, err := c.isOrg(ctx, namespace)
	if err != nil {
		return nil, err
	}
	kind := "users"
	if org {
		kind = "orgs"
	}
	var out []meta.Repository
	err = c.each(ctx, fmt.Sprintf("/%s/%s/packages?package_type=container&per_page=100", kind, url.PathEscape(namespace)), func(raw json.RawMessage) error {
		var page []pkg
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, p := range page {
			r := meta.Repository{
				Name:       namespace + "/" + p.Name,
				Visibility: p.Visibility,
				Versions:   p.VersionCount,
				Updated:    p.UpdatedAt,
			}
			if p.Repository != nil {
				r.Source = p.Repository.FullName
			}
			out = append(out, r)
		}
		return nil
	})
	return out, err
}

// Tags implements meta.Provider: when the version (manifest) each tag points
// to was pushed. repo is "owner/package", the package name may hold slashes.
func (c *Client) Tags(ctx context.Context, repo string) (map[string]meta.TagInfo, error) {
	if c.token == "" {
		return nil, ErrNoToken
	}
	owner, name, ok := strings.Cut(strings.ToLower(strings.Trim(repo, "/")), "/")
	if !ok || name == "" {
		return nil, fmt.Errorf("not a ghcr.io package: %q", repo)
	}
	path, err := c.versionsPath(ctx, owner, name)
	if err != nil {
		return nil, err
	}
	out := map[string]meta.TagInfo{}
	err = c.each(ctx, path, func(raw json.RawMessage) error {
		var page []version
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, v := range page {
			for _, tag := range v.Metadata.Container.Tags {
				// Newest first: a tag found again on an older version moved.
				if _, seen := out[tag]; !seen {
					out[tag] = meta.TagInfo{Digest: v.Name, Pushed: v.CreatedAt}
				}
			}
		}
		return nil
	})
	return out, err
}

// versionsPath is where the versions of a package are listed. GitHub lists
// the versions of a user's private packages only to that user, under /user.
func (c *Client) versionsPath(ctx context.Context, owner, name string) (string, error) {
	org, err := c.isOrg(ctx, owner)
	if err != nil {
		return "", err
	}
	escaped := url.PathEscape(name)
	switch {
	case org:
		return fmt.Sprintf("/orgs/%s/packages/container/%s/versions?per_page=100", url.PathEscape(owner), escaped), nil
	case c.isSelf(ctx, owner):
		return fmt.Sprintf("/user/packages/container/%s/versions?per_page=100", escaped), nil
	}
	return fmt.Sprintf("/users/%s/packages/container/%s/versions?per_page=100", url.PathEscape(owner), escaped), nil
}

// isOrg tells organizations from users; the packages API has separate paths
// for them.
func (c *Client) isOrg(ctx context.Context, owner string) (bool, error) {
	c.mu.Lock()
	org, ok := c.owners[owner]
	c.mu.Unlock()
	if ok {
		return org, nil
	}
	var u struct {
		Type string `json:"type"`
	}
	if err := c.get(ctx, c.base()+"/users/"+url.PathEscape(owner), &u, nil); err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound {
			return false, fmt.Errorf("no GitHub user or organization %q", owner)
		}
		return false, err
	}
	org = u.Type == "Organization"
	c.mu.Lock()
	if c.owners == nil {
		c.owners = map[string]bool{}
	}
	c.owners[owner] = org
	c.mu.Unlock()
	return org, nil
}

// isSelf reports whether owner is the user the token belongs to. Tokens of
// GitHub Apps (GITHUB_TOKEN in Actions) have no user.
func (c *Client) isSelf(ctx context.Context, owner string) bool {
	login, err := c.user(ctx)
	return err == nil && strings.EqualFold(login, owner)
}

func (c *Client) user(ctx context.Context) (string, error) {
	c.mu.Lock()
	login := c.login
	c.mu.Unlock()
	if login != nil {
		return *login, nil
	}
	var u struct {
		Login string `json:"login"`
	}
	if err := c.get(ctx, c.base()+"/user", &u, nil); err != nil {
		return "", err
	}
	c.mu.Lock()
	c.login = &u.Login
	c.mu.Unlock()
	return u.Login, nil
}

func (c *Client) base() string {
	if b := strings.TrimSuffix(c.BaseURL, "/"); b != "" {
		return b
	}
	return DefaultBaseURL
}

// each fetches path and the pages after it (Link: rel="next"), up to
// MaxPages, and hands each page to fn.
func (c *Client) each(ctx context.Context, path string, fn func(json.RawMessage) error) error {
	base := c.base()
	maxPages := c.MaxPages
	if maxPages <= 0 {
		maxPages = 20
	}
	next := base + path
	for page := 0; next != "" && page < maxPages; page++ {
		// The token goes to the API host only.
		if !strings.HasPrefix(next, base+"/") {
			return fmt.Errorf("GitHub API: unexpected pagination link %q", next)
		}
		var raw json.RawMessage
		var link string
		if err := c.get(ctx, next, &raw, &link); err != nil {
			return err
		}
		if err := fn(raw); err != nil {
			return fmt.Errorf("GitHub API: %w", err)
		}
		next = nextLink(link)
	}
	return nil
}

// nextLink returns the rel="next" URL of a Link header.
func nextLink(header string) string {
	for _, part := range strings.Split(header, ",") {
		target, params, ok := strings.Cut(part, ";")
		if !ok {
			continue
		}
		for _, p := range strings.Split(params, ";") {
			if k, v, _ := strings.Cut(strings.TrimSpace(p), "="); k == "rel" && strings.Trim(v, `"`) == "next" {
				return strings.Trim(strings.TrimSpace(target), "<>")
			}
		}
	}
	return ""
}

// APIError is an error response of the GitHub API.
type APIError struct {
	Status  int
	Message string
	// source says where the token came from, for the error text.
	source string
	// scopes are the scopes of a classic token (X-OAuth-Scopes), if sent.
	scopes *string
}

func (e *APIError) Error() string {
	switch {
	case e.Status == http.StatusUnauthorized:
		return fmt.Sprintf("GitHub rejected the token from %s: %s", e.source, e.Message)
	case e.Status == http.StatusForbidden && e.scopes != nil && !strings.Contains(*e.scopes, "packages"):
		return fmt.Sprintf("the GitHub token from %s lacks the read:packages scope", e.source)
	}
	return fmt.Sprintf("GitHub API: HTTP %d: %s", e.Status, e.Message)
}

func (c *Client) get(ctx context.Context, u string, out any, link *string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		apiErr := &APIError{Status: resp.StatusCode, source: c.source}
		var msg struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(body, &msg) == nil && msg.Message != "" {
			apiErr.Message = msg.Message
		} else {
			apiErr.Message = strings.TrimSpace(string(body))
		}
		if s, ok := resp.Header["X-Oauth-Scopes"]; ok {
			scopes := strings.Join(s, ",")
			apiErr.scopes = &scopes
		}
		return apiErr
	}
	if link != nil {
		*link = resp.Header.Get("Link")
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out)
}
