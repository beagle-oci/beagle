// Package dockerhub reads what the registry API of Docker Hub does not tell
// from the Docker Hub API: push and pull times of tags, and the repositories
// of a user or organization (namespace).
package dockerhub

import (
	"bytes"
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

// DefaultBaseURL is the Docker Hub API endpoint.
const DefaultBaseURL = "https://hub.docker.com"

// Official is the namespace of the Docker Official Images.
const Official = "library"

// Client is a read-only Docker Hub API client. It works anonymously, which
// shows public repositories; with credentials it signs in and shows the
// private ones the account may see.
type Client struct {
	BaseURL   string
	HTTP      *http.Client
	UserAgent string
	// MaxPages caps pagination (100 tags or repositories per page).
	// Defaults to 20.
	MaxPages int

	mu               sync.Mutex
	username, secret string
	tried            bool
	token            string
	authErr          error
}

// New returns an anonymous client for hub.docker.com.
func New(httpClient *http.Client) *Client {
	return &Client{BaseURL: DefaultBaseURL, HTTP: httpClient}
}

// SetCredentials makes the client sign in with the credentials of docker
// login: a username and a password, personal access token or organization
// access token, or the access token Docker's own sign-in stores.
func (c *Client) SetCredentials(username, secret string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.username, c.secret = username, secret
	c.tried, c.token, c.authErr = false, "", nil
}

// Name implements meta.Provider.
func (c *Client) Name() string { return "docker-hub" }

// Capabilities implements meta.Provider.
func (c *Client) Capabilities() meta.Capabilities {
	return meta.Capabilities{Pushed: true, Pulled: true}
}

// About implements meta.Lister.
func (c *Client) About() (name, status string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.username == "" || c.secret == "":
		return "Docker Hub", "API anonymous (public repositories)"
	case c.authErr != nil:
		return "Docker Hub", "API anonymous, sign-in failed: " + c.authErr.Error()
	}
	return "Docker Hub", "API signed in (docker login)"
}

// DefaultNamespace implements meta.Lister: the user of docker login, else
// the Docker Official Images.
func (c *Client) DefaultNamespace(context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.username != "" && c.secret != "" {
		return strings.ToLower(c.username), nil
	}
	return Official, nil
}

type repoPage struct {
	Next    string `json:"next"`
	Results []struct {
		Name        string    `json:"name"`
		Description string    `json:"description"`
		IsPrivate   bool      `json:"is_private"`
		StarCount   int       `json:"star_count"`
		PullCount   int64     `json:"pull_count"`
		LastUpdated time.Time `json:"last_updated"`
	} `json:"results"`
}

// Repositories implements meta.Lister: the repositories of a user or an
// organization, by name.
func (c *Client) Repositories(ctx context.Context, namespace string) ([]meta.Repository, error) {
	namespace = strings.ToLower(strings.Trim(namespace, "/"))
	if namespace == "" || strings.Contains(namespace, "/") {
		return nil, fmt.Errorf("not a Docker Hub user or organization: %q", namespace)
	}
	var out []meta.Repository
	err := c.each(ctx, fmt.Sprintf("/v2/namespaces/%s/repositories?page_size=100&ordering=name", url.PathEscape(namespace)), func(raw json.RawMessage) (string, error) {
		var p repoPage
		if err := json.Unmarshal(raw, &p); err != nil {
			return "", err
		}
		for _, r := range p.Results {
			visibility := "public"
			if r.IsPrivate {
				visibility = "private"
			}
			out = append(out, meta.Repository{
				Name: namespace + "/" + r.Name, Visibility: visibility, Pulls: r.PullCount, Stars: r.StarCount,
				Updated: r.LastUpdated, Description: r.Description,
			})
		}
		return p.Next, nil
	})
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound && len(out) == 0 {
		return nil, fmt.Errorf("no Docker Hub user or organization %q", namespace)
	}
	return out, c.incomplete(err, len(out), "repositories")
}

// incomplete explains a list cut short after n items.
func (c *Client) incomplete(err error, n int, what string) error {
	var t *truncated
	if !errors.As(err, &t) {
		return err
	}
	c.mu.Lock()
	signedIn := c.token != ""
	c.mu.Unlock()
	if !signedIn {
		return fmt.Errorf("%w: Docker Hub shows anonymous users only the first %d %s, docker login to see all", meta.ErrIncomplete, n, what)
	}
	return fmt.Errorf("%w: Docker Hub stopped after %d %s: %w", meta.ErrIncomplete, n, what, t.cause)
}

// Exists reports whether the repository "namespace/name" exists (for the
// account, if signed in).
func (c *Client) Exists(ctx context.Context, repo string) (bool, error) {
	ns, name, ok := strings.Cut(repo, "/")
	if !ok {
		ns, name = Official, repo
	}
	var r struct {
		Name string `json:"name"`
	}
	err := c.get(ctx, fmt.Sprintf("%s/v2/namespaces/%s/repositories/%s", c.base(), url.PathEscape(ns), url.PathEscape(name)), &r)
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound {
		return false, nil
	}
	return err == nil, err
}

type tagPage struct {
	Next    string `json:"next"`
	Results []struct {
		Name          string     `json:"name"`
		Digest        string     `json:"digest"`
		LastUpdated   *time.Time `json:"last_updated"`
		TagLastPushed *time.Time `json:"tag_last_pushed"`
		TagLastPulled *time.Time `json:"tag_last_pulled"`
	} `json:"results"`
}

// Tags implements meta.Provider. repo is "namespace/name"; single names use
// the "library" namespace. A list cut short comes with meta.ErrIncomplete.
func (c *Client) Tags(ctx context.Context, repo string) (map[string]meta.TagInfo, error) {
	ns, name, ok := strings.Cut(repo, "/")
	if !ok {
		ns, name = Official, repo
	}
	out := map[string]meta.TagInfo{}
	err := c.each(ctx, fmt.Sprintf("/v2/namespaces/%s/repositories/%s/tags?page_size=100", url.PathEscape(ns), url.PathEscape(name)), func(raw json.RawMessage) (string, error) {
		var p tagPage
		if err := json.Unmarshal(raw, &p); err != nil {
			return "", err
		}
		for _, r := range p.Results {
			info := meta.TagInfo{Digest: r.Digest}
			switch {
			case r.TagLastPushed != nil:
				info.Pushed = *r.TagLastPushed
			case r.LastUpdated != nil:
				info.Pushed = *r.LastUpdated
			}
			if r.TagLastPulled != nil {
				info.Pulled = *r.TagLastPulled
			}
			out[r.Name] = info
		}
		return p.Next, nil
	})
	return out, c.incomplete(err, len(out), "tags")
}

func (c *Client) base() string {
	if b := strings.TrimSuffix(c.BaseURL, "/"); b != "" {
		return b
	}
	return DefaultBaseURL
}

// each fetches path and the pages after it (the "next" link of each page,
// returned by fn), up to MaxPages. Docker Hub refuses anonymous users pages
// past an offset (HTTP 403); a later page refused wraps meta.ErrIncomplete.
func (c *Client) each(ctx context.Context, path string, fn func(json.RawMessage) (string, error)) error {
	base := c.base()
	maxPages := c.MaxPages
	if maxPages <= 0 {
		maxPages = 20
	}
	next := base + path
	for page := 0; next != "" && page < maxPages; page++ {
		// Only follow pagination links that stay on the API host.
		if !strings.HasPrefix(next, base+"/") {
			return fmt.Errorf("docker hub: unexpected pagination link %q", next)
		}
		var raw json.RawMessage
		if err := c.get(ctx, next, &raw); err != nil {
			var apiErr *APIError
			if page > 0 && errors.As(err, &apiErr) && apiErr.Status == http.StatusForbidden {
				return &truncated{err}
			}
			return err
		}
		var err error
		if next, err = fn(raw); err != nil {
			return fmt.Errorf("docker hub API: %w", err)
		}
	}
	return nil
}

// APIError is an error response of the Docker Hub API.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("docker hub API: HTTP %d", e.Status)
	}
	return fmt.Sprintf("docker hub API: HTTP %d: %s", e.Status, e.Message)
}

// bearer returns the token to sign in with, exchanging the credentials for
// one at the first call; "" means anonymous.
func (c *Client) bearer(ctx context.Context) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tried || c.username == "" || c.secret == "" {
		return c.token
	}
	token, err := c.exchange(ctx)
	switch {
	case err == nil:
		c.token = token
	case ctx.Err() != nil:
		// Try again with the next request.
		return ""
	case looksLikeJWT(c.secret):
		// Docker's own sign-in stores an access token, not a password.
		c.token = c.secret
	default:
		c.authErr = err
	}
	c.tried = true
	return c.token
}

// rejected drops a token the API refused; the client goes on anonymously.
func (c *Client) rejected(token string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token == token {
		c.token, c.authErr = "", err
	}
}

// looksLikeJWT reports whether s has the form of a JSON Web Token.
func looksLikeJWT(s string) bool {
	return strings.HasPrefix(s, "eyJ") && strings.Count(s, ".") == 2
}

// exchange trades the credentials for a short-lived access token.
func (c *Client) exchange(ctx context.Context) (string, error) {
	body, err := json.Marshal(map[string]string{"identifier": c.username, "secret": c.secret})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base()+"/v2/auth/token", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := c.do(req, &out); err != nil {
		return "", err
	}
	if out.AccessToken == "" {
		return "", errors.New("no access token")
	}
	return out.AccessToken, nil
}

// get fetches u, signed in if possible. A token the API rejects is dropped
// and the request repeated anonymously.
func (c *Client) get(ctx context.Context, u string, out any) error {
	token := c.bearer(ctx)
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return err
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		err = c.do(req, out)
		var apiErr *APIError
		if token == "" || !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized {
			return err
		}
		c.rejected(token, errors.New("token rejected"))
		token = ""
	}
}

func (c *Client) do(req *http.Request, out any) error {
	req.Header.Set("Accept", "application/json")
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
		apiErr := &APIError{Status: resp.StatusCode}
		var msg struct {
			Message string `json:"message"`
			Detail  string `json:"detail"`
		}
		if json.Unmarshal(body, &msg) == nil && (msg.Message != "" || msg.Detail != "") {
			apiErr.Message = msg.Message
			if apiErr.Message == "" {
				apiErr.Message = msg.Detail
			}
		} else {
			apiErr.Message = strings.TrimSpace(string(body))
		}
		return apiErr
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out)
}

// truncated is a later page the API refused: the list is incomplete.
type truncated struct{ cause error }

func (t *truncated) Error() string        { return t.cause.Error() }
func (t *truncated) Unwrap() error        { return t.cause }
func (t *truncated) Is(target error) bool { return target == meta.ErrIncomplete }
