package ui

import (
	"cmp"
	"errors"
	"fmt"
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
	// visibility and source come from a Lister (GHCR).
	visibility string
	source     string
}

// reposView lists repositories: from the registry catalog, on Harbor from
// the repositories API of one project, or from a Lister (GHCR) those of a
// namespace.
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
// GHCR the packages of a user or organization), or of the user of the
// credentials if namespace is empty.
func newNamespaceView(namespace string) *reposView {
	return &reposView{
		listed:    true,
		namespace: strings.ToLower(strings.Trim(namespace, "/")),
		list: newList(
			[]column{{title: "NAME", flex: 1}, {title: "VISIBILITY", max: 10}, {title: "VERSIONS", max: 8, right: true}, {title: "UPDATED", max: 19}, {title: "SOURCE", max: 40}},
			func(r repoItem) []string {
				versions := "-"
				if r.artifacts >= 0 {
					versions = fmt.Sprint(r.artifacts)
				}
				return []string{r.name, cmp.Or(r.visibility, "-"), versions, formatTime(r.updated, "-"), cmp.Or(r.source, "-")}
			}, nil),
	}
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
				msg.repos = append(msg.repos, repoItem{name: r.Name, artifacts: int64(r.Versions), updated: r.Updated, visibility: r.Visibility, source: r.Source})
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
		if msg.err != nil && !v.unavailable {
			v.err = msg.err
			if errors.Is(msg.err, meta.ErrNoCredentials) {
				// The view explains it; the status line has no room.
				return nil
			}
			return flashErr(msg.err)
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
