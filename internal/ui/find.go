package ui

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/beagle-oci/beagle/internal/find"
)

// findTags is how many tags of each repository :find searches, the highest
// versions first; a searches all.
const findTags = 3

// findTick is how often the find view takes the new results. Tests
// shorten it.
var findTick = 150 * time.Millisecond

// findScope is where :find searches.
type findScope struct {
	// label names it in the title, e.g. "project team-a".
	label string
	repos func(ctx context.Context, e *env) ([]string, error)
}

// findView searches the SBOMs attached to the images in its scope for a
// package and lists what it finds while it searches. esc stops the search.
type findView struct {
	baseView
	query   find.Query
	scope   findScope
	allTags bool
	search  *find.Search
	results []find.Result
	list    *list[find.Result]
	// progress and stopped describe the search.
	progress find.Progress
	stopped  bool
}

type findTickMsg struct {
	viewID int
	search *find.Search
}

func (m findTickMsg) target() int { return m.viewID }

func newFindView(q find.Query, scope findScope) *findView {
	return &findView{
		query: q,
		scope: scope,
		list: newList(
			[]column{{title: "REPOSITORY", flex: 1}, {title: "TAG", max: 20}, {title: "PLATFORM", max: 14},
				{title: "PACKAGE", max: 40}, {title: "VERSION", max: 24}, {title: "TYPE", max: 10}, {title: "LICENSE", max: 20}},
			func(r find.Result) []string {
				p := r.Package
				return []string{r.Repository, r.Tag, r.Platform, p.Name, p.Version, p.Type, p.License}
			}, nil),
	}
}

func (v *findView) crumb() string   { return "find" }
func (v *findView) title() string   { return "find" }
func (v *findView) subject() string { return v.query.String() + " in " + v.scope.label }
func (v *findView) count() int      { return v.list.count() }

func (v *findView) hints() []hint {
	tags := hint{keys.ToggleAll.Help().Key, "search all tags"}
	if v.allTags {
		tags.desc = fmt.Sprintf("search %d tags per repository", findTags)
	}
	h := []hint{{"enter", "SBOM"}, hintOf(keys.Subject), tags, copyHint(), hintOf(keys.Save)}
	if v.busy {
		h = append(h, hint{"esc", "stop"})
	}
	return h
}

func (v *findView) setSize(w, h int) {
	v.baseView.setSize(w, h)
	v.list.setSize(w, max(h-2, 1))
}

func (v *findView) setFilter(f string) { v.list.setFilter(f) }
func (v *findView) filter() string     { return v.list.filter }

// init starts the search over.
func (v *findView) init(e *env) tea.Cmd {
	v.close()
	v.busy, v.err, v.stopped = true, nil, false
	v.results, v.progress = nil, find.Progress{}
	v.list.setItems(nil)
	tags := findTags
	if v.allTags {
		tags = 0
	}
	scope := v.scope
	v.search = find.Start(e.ctx, find.Options{
		Client:       e.client,
		Repositories: func(ctx context.Context) ([]string, error) { return scope.repos(ctx, e) },
		Query:        v.query,
		Tags:         tags,
		MaxSize:      maxDocumentSize,
		Cache:        e.sboms,
		Timeout:      requestTimeout,
	})
	return v.tick(0)
}

func (v *findView) tick(d time.Duration) tea.Cmd {
	msg := findTickMsg{viewID: v.id(), search: v.search}
	if d == 0 {
		return func() tea.Msg { return msg }
	}
	return tea.Tick(d, func(time.Time) tea.Msg { return msg })
}

// back stops a running search; esc then leaves the view.
func (v *findView) back() bool {
	if !v.busy {
		return false
	}
	v.search.Stop()
	return true
}

func (v *findView) close() {
	if v.search != nil {
		v.search.Stop()
	}
}

func (v *findView) update(e *env, msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case findTickMsg:
		if msg.search != v.search {
			return nil
		}
		results, p, done, err := v.search.Since(len(v.results))
		if len(results) > 0 {
			v.results = append(v.results, results...)
			v.list.setItems(v.results)
		}
		v.progress = p
		if !done {
			return v.tick(findTick)
		}
		v.busy = false
		switch {
		case errors.Is(err, context.Canceled):
			v.stopped = true
		case err != nil:
			v.err = err
			return flashErr(err)
		}
	case tea.KeyMsg:
		r, ok := v.list.selected()
		switch {
		case key.Matches(msg, keys.Reload):
			return v.init(e)
		case key.Matches(msg, keys.ToggleAll):
			v.allTags = !v.allTags
			return v.init(e)
		case !ok:
			v.list.update(msg)
		case key.Matches(msg, keys.Open):
			d := newDocumentView(r.Repository, r.SBOM, &r.Layer, r.Subject)
			d.setFilter(r.Package.Name)
			return push(d)
		case key.Matches(msg, keys.Subject):
			return push(newManifestView(r.Repository, r.Subject.String(), nil))
		case key.Matches(msg, keys.Copy):
			ref := fmt.Sprintf("%s/%s@%s", e.client.Host(), r.Repository, r.Subject)
			copyToClipboard(ref)
			return flash(flashInfo, "Copied %s", ref)
		case key.Matches(msg, keys.Commands):
			return push(newCommandsView(r.Repository, r.Subject.String(), nil, ""))
		case key.Matches(msg, keys.Save):
			return askSave(saveBlob(r.Repository, "SBOM", blobFileName(r.Repository, r.Tag, "sbom", r.Layer), r.Layer))
		default:
			v.list.update(msg)
		}
	}
	return nil
}

// status sums up the search for the line above the results.
func (v *findView) status() string {
	p := v.progress
	tags := fmt.Sprintf("the %d highest tags", findTags)
	if v.allTags {
		tags = "all tags"
	}
	var s string
	switch {
	case v.busy && p.Repositories == 0:
		s = "Listing repositories…"
	case v.busy:
		s = fmt.Sprintf("Searching %s: %d/%d repositories, %d tags, %d SBOMs read", tags, p.Searched, p.Repositories, p.Tags, p.SBOMs)
	default:
		s = fmt.Sprintf("Searched %s: %d/%d repositories, %d tags, %d SBOMs", tags, p.Searched, p.Repositories, p.Tags, p.SBOMs)
		if v.stopped {
			s += " (stopped)"
		}
	}
	if p.Errors > 0 {
		s += fmt.Sprintf(" · %d not readable, last: %v", p.Errors, p.LastError)
	}
	return s
}

func (v *findView) render() string {
	status := styleMuted
	if v.progress.Errors > 0 {
		status = styleWarn
	}
	line := status.Render(ansi.Truncate(sanitize(v.status(), false), v.width, "…"))
	var body string
	switch {
	case v.err != nil:
		body = centered(v.width, v.height-2, styleError.Render(v.err.Error()))
	case len(v.results) == 0 && v.busy:
		body = centered(v.width, v.height-2, styleMuted.Render("Searching SBOMs for "+v.query.String()+"…"))
	case len(v.results) == 0:
		lines := []string{styleMuted.Render("No SBOM lists " + v.query.String() + ".")}
		if !v.allTags {
			lines = append(lines, "", styleValue.Render("Press ")+stylePrompt.Render(keys.ToggleAll.Help().Key)+styleValue.Render(" to search all tags."))
		}
		body = centered(v.width, v.height-2, lines...)
	default:
		body = v.list.view()
	}
	return line + "\n\n" + body
}

// findScope returns where :find searches, going by the views from the top:
// the repository of a tag list or manifest, the repositories a list shows
// (as filtered), or the repositories of the Harbor projects it shows.
func (a *App) findScope() (findScope, error) {
	single := func(repo string) (findScope, error) {
		return findScope{label: repo, repos: func(context.Context, *env) ([]string, error) { return []string{repo}, nil }}, nil
	}
	for i := len(a.stack) - 1; i >= 0; i-- {
		switch v := a.stack[i].(type) {
		case *findView:
			return v.scope, nil
		case *tagsView:
			return single(v.repo)
		case *manifestView:
			return single(v.repo)
		case *referrersView:
			return single(v.repo)
		case *documentView:
			if v.repo != "" {
				return single(v.repo)
			}
		case *reposView:
			return reposScope(v)
		case *projectsView:
			return projectsScope(v)
		}
	}
	return findScope{}, errors.New("nothing to search here: open a repository list or a repository first")
}

func reposScope(v *reposView) (findScope, error) {
	names := make([]string, 0, v.list.count())
	for _, r := range v.list.shown() {
		names = append(names, r.name)
	}
	switch {
	case v.busy && len(names) == 0:
		return findScope{}, errors.New("the repositories are still loading")
	case len(names) == 0:
		return findScope{}, errors.New("no repositories to search")
	}
	label := "repository"
	if len(names) > 1 {
		label = "repositories"
	}
	label = fmt.Sprintf("%d %s", len(names), label)
	if owner := v.subject(); owner != "" {
		label += " of " + owner
	}
	return findScope{label: label, repos: func(context.Context, *env) ([]string, error) { return names, nil }}, nil
}

// projectsScope searches the repositories of the projects listed, except
// proxy caches: asking them for tags and referrers would make Harbor ask the
// registries they cache.
func projectsScope(v *projectsView) (findScope, error) {
	var projects []string
	for _, p := range v.list.shown() {
		if !p.ProxyCache() {
			projects = append(projects, p.Name)
		}
	}
	switch {
	case v.busy && len(projects) == 0:
		return findScope{}, errors.New("the projects are still loading")
	case len(projects) == 0:
		return findScope{}, errors.New("no projects to search, proxy caches aside")
	}
	label := "all projects"
	switch {
	case v.list.filter != "" && len(projects) == 1:
		label = "project " + projects[0]
	case v.list.filter != "":
		label = fmt.Sprintf("%d projects", len(projects))
	}
	return findScope{label: label, repos: func(ctx context.Context, e *env) ([]string, error) {
		var names []string
		var errs []error
		for _, p := range projects {
			pctx, cancel := context.WithTimeout(ctx, requestTimeout)
			repos, err := e.harbor.Repositories(pctx, p)
			cancel()
			if err != nil {
				errs = append(errs, fmt.Errorf("project %s: %w", p, err))
			}
			for _, r := range repos {
				names = append(names, r.Name)
			}
		}
		return names, errors.Join(errs...)
	}}, nil
}

// findCommand runs :find.
func (a *App) findCommand(arg string) tea.Cmd {
	q, err := find.ParseQuery(arg)
	if err != nil {
		return flashErr(err)
	}
	scope, err := a.findScope()
	if err != nil {
		return flashErr(err)
	}
	return a.pushView(newFindView(q, scope))
}
