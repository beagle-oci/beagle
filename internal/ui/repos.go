package ui

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/beagle-oci/beagle/internal/harbor"
	"github.com/beagle-oci/beagle/internal/meta"
	"github.com/beagle-oci/beagle/internal/oci"
)

// maxRepositories caps the catalog listing.
const maxRepositories = 10000

type repoItem struct {
	name      string
	artifacts int64
	pulls     int64
	updated   time.Time
	// The others come from a Lister (GHCR, Docker Hub).
	visibility  string
	stars       int
	source      string
	description string
}

// reposView lists repositories: from the registry catalog, on Harbor from
// the repositories API of one project, or from a Lister (GHCR, Docker Hub)
// those of a namespace.
type reposView struct {
	baseView
	project string
	// listed views ask the Lister for namespace, which is the user of the
	// credentials if empty until loaded.
	listed      bool
	namespace   string
	list        *list[repoItem]
	unavailable bool
}

type reposLoadedMsg struct {
	viewID    int
	repos     []repoItem
	namespace string
	err       error
}

func (m reposLoadedMsg) target() int { return m.viewID }

// newReposView lists repositories via the catalog API.
func newReposView() *reposView {
	return &reposView{
		list: newList([]column{{title: "NAME", flex: 1}},
			func(r repoItem) []string { return []string{r.name} }, nil),
	}
}

// newProjectReposView lists the repositories of a Harbor project.
func newProjectReposView(project string) *reposView {
	return &reposView{
		project: project,
		list: newList(
			[]column{{title: "NAME", flex: 1}, {title: "ARTIFACTS", max: 9, right: true}, {title: "PULLS", max: 9, right: true}, {title: "UPDATED", max: 19}},
			func(r repoItem) []string {
				return []string{r.name, fmt.Sprint(r.artifacts), fmt.Sprint(r.pulls), formatTime(r.updated, "-")}
			}, nil),
	}
}

// newNamespaceView lists the repositories of a namespace via the Lister (on
// GHCR the packages of a user or organization), or the default namespace of
// the Lister if namespace is empty. Columns follow what the API tells.
func newNamespaceView(namespace string) *reposView {
	return &reposView{
		listed:    true,
		namespace: strings.ToLower(strings.Trim(namespace, "/")),
		list: newList([]column{{title: "NAME", flex: 1}},
			func(r repoItem) []string { return []string{r.name} }, nil),
	}
}

// namespaceColumn is a column of the namespace view, shown if any
// repository has a value for it.
type namespaceColumn struct {
	column
	has   func(repoItem) bool
	value func(repoItem) string
}

var namespaceColumns = []namespaceColumn{
	{column{title: "NAME", flex: 1}, func(repoItem) bool { return true }, func(r repoItem) string { return r.name }},
	{column{title: "VISIBILITY", max: 10}, func(r repoItem) bool { return r.visibility != "" }, func(r repoItem) string { return cmp.Or(r.visibility, "-") }},
	{column{title: "VERSIONS", max: 8, right: true}, func(r repoItem) bool { return r.artifacts > 0 }, func(r repoItem) string { return fmt.Sprint(r.artifacts) }},
	{column{title: "PULLS", max: 7, right: true}, func(r repoItem) bool { return r.pulls > 0 }, func(r repoItem) string { return humanCount(r.pulls) }},
	{column{title: "STARS", max: 6, right: true}, func(r repoItem) bool { return r.stars > 0 }, func(r repoItem) string { return humanCount(int64(r.stars)) }},
	{column{title: "UPDATED", max: 19}, func(r repoItem) bool { return !r.updated.IsZero() }, func(r repoItem) string { return formatTime(r.updated, "-") }},
	{column{title: "SOURCE", max: 40}, func(r repoItem) bool { return r.source != "" }, func(r repoItem) string { return cmp.Or(r.source, "-") }},
	{column{title: "DESCRIPTION", flex: 2}, func(r repoItem) bool { return r.description != "" }, func(r repoItem) string { return r.description }},
}

// setNamespaceColumns picks the columns the repositories have values for.
func (v *reposView) setNamespaceColumns(repos []repoItem) {
	var cols []namespaceColumn
	for _, c := range namespaceColumns {
		if slices.ContainsFunc(repos, c.has) {
			cols = append(cols, c)
		}
	}
	if len(cols) == 0 {
		cols = namespaceColumns[:1]
	}
	v.list.cols = make([]column, len(cols))
	for i, c := range cols {
		v.list.cols[i] = c.column
	}
	v.list.row = func(r repoItem) []string {
		out := make([]string, len(cols))
		for i, c := range cols {
			out[i] = c.value(r)
		}
		return out
	}
}

// humanCount shortens large counts: 1234 → 1.2k, 7123456789 → 7.1B.
func humanCount(n int64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.1fB", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.1fM", float64(n)/1e6)
	case n >= 1e3:
		return fmt.Sprintf("%.1fk", float64(n)/1e3)
	}
	return fmt.Sprint(n)
}

func (v *reposView) crumb() string   { return "repositories" }
func (v *reposView) title() string   { return "repositories" }
func (v *reposView) subject() string { return cmp.Or(v.project, v.namespace) }
func (v *reposView) count() int {
	if v.unavailable {
		return -1
	}
	return v.list.count()
}

func (v *reposView) refreshRows() { v.list.refresh() }

func (v *reposView) hints() []hint {
	return []hint{{"enter", "tags"}, hintOf(keys.Reload)}
}

func (v *reposView) setSize(w, h int) {
	v.baseView.setSize(w, h)
	v.list.setSize(w, h)
}

func (v *reposView) setFilter(f string) { v.list.setFilter(f) }
func (v *reposView) filter() string     { return v.list.filter }

// names returns the loaded repository names, used for command completion.
func (v *reposView) names() []string {
	out := make([]string, len(v.list.items))
	for i, r := range v.list.items {
		out[i] = r.name
	}
	return out
}

func (v *reposView) init(e *env) tea.Cmd {
	v.busy, v.err = true, nil
	id, project, listed, namespace := v.id(), v.project, v.listed, v.namespace
	return func() tea.Msg {
		ctx, cancel := e.timeout()
		defer cancel()
		msg := reposLoadedMsg{viewID: id, namespace: namespace}
		if listed && e.lister != nil {
			var err error
			if msg.namespace == "" {
				msg.namespace, err = e.lister.DefaultNamespace(ctx)
			}
			var repos []meta.Repository
			if err == nil {
				repos, err = e.lister.Repositories(ctx, msg.namespace)
			}
			msg.err = err
			for _, r := range repos {
				msg.repos = append(msg.repos, repoItem{
					name: r.Name, artifacts: int64(r.Versions), pulls: r.Pulls, stars: r.Stars, updated: r.Updated,
					visibility: r.Visibility, source: r.Source, description: r.Description,
				})
			}
			return msg
		}
		if project != "" && e.harbor != nil {
			repos, err := e.harbor.Repositories(ctx, project)
			msg.err = err
			for _, r := range repos {
				msg.repos = append(msg.repos, repoItem{name: r.Name, artifacts: r.ArtifactCount, pulls: r.PullCount, updated: r.UpdateTime})
			}
			return msg
		}
		names, err := e.client.Repositories(ctx, maxRepositories)
		msg.err = err
		for _, n := range names {
			msg.repos = append(msg.repos, repoItem{name: n})
		}
		return msg
	}
}

func (v *reposView) update(e *env, msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case reposLoadedMsg:
		v.busy = false
		v.namespace = msg.namespace
		v.unavailable = errors.Is(msg.err, oci.ErrCatalogUnavailable)
		if errors.Is(msg.err, meta.ErrIncomplete) {
			// Show what came, and say why the rest is missing.
			v.setNamespaceColumns(msg.repos)
			v.list.setItems(msg.repos)
			return flash(flashWarn, "%v", msg.err)
		}
		if msg.err != nil && !v.unavailable {
			v.err = msg.err
			if errors.Is(msg.err, meta.ErrNoCredentials) {
				// The view explains it; the status line has no room.
				return nil
			}
			return flashErr(msg.err)
		}
		if v.listed {
			v.setNamespaceColumns(msg.repos)
		}
		v.list.setItems(msg.repos)
	case tea.KeyMsg:
		switch {
		case key.Matches(msg, keys.Reload):
			return v.init(e)
		case key.Matches(msg, keys.Open):
			if repo, ok := v.list.selected(); ok {
				return push(newTagsView(repo.name))
			}
		default:
			v.list.update(msg)
		}
	}
	return nil
}

func (v *reposView) render() string {
	switch {
	case v.unavailable:
		return centered(v.width, v.height,
			styleWarn.Render("This registry does not expose the catalog API."),
			"",
			styleValue.Render("Open a repository with ")+stylePrompt.Render(":repo <name>"),
			styleValue.Render("or start beagle with ")+stylePrompt.Render("beagle <registry>/<repository>"),
		)
	case errors.Is(v.err, meta.ErrNoCredentials):
		lines := strings.Split(strings.TrimPrefix(v.err.Error(), meta.ErrNoCredentials.Error()+": "), "\n")
		out := []string{styleWarn.Render(lines[0]), ""}
		for _, l := range lines[1:] {
			out = append(out, styleValue.Render(l))
		}
		out = append(out, "", styleValue.Render("Open a repository with ")+stylePrompt.Render(":repo <owner>/<name>"))
		return centered(v.width, v.height, out...)
	case errors.Is(v.err, harbor.ErrUnauthorized) && len(v.list.items) == 0:
		return centered(v.width, v.height,
			styleError.Render("Not allowed to list the repositories of project "+v.project+"."),
			"",
			styleValue.Render("Log in with ")+stylePrompt.Render("docker login <registry>")+styleValue.Render(" and restart beagle."),
		)
	case v.err != nil && len(v.list.items) == 0:
		return centered(v.width, v.height, styleError.Render(v.err.Error()))
	case v.busy && len(v.list.items) == 0:
		return centered(v.width, v.height, styleMuted.Render("Loading repositories…"))
	case len(v.list.items) == 0:
		return centered(v.width, v.height, styleMuted.Render("No repositories."))
	}
	return v.list.view()
}

// centered places lines in the middle of a w×h area.
func centered(w, h int, lines ...string) string {
	block := lipgloss.JoinVertical(lipgloss.Center, lines...)
	return lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, block)
}
