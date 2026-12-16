// Package ui implements beagle's k9s-style terminal user interface on top
// of Bubble Tea.
package ui

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/beagle-oci/beagle/internal/find"
	"github.com/beagle-oci/beagle/internal/harbor"
	"github.com/beagle-oci/beagle/internal/meta"
	"github.com/beagle-oci/beagle/internal/oci"
	"github.com/beagle-oci/beagle/internal/sigverify"
)

// Options configure the app.
type Options struct {
	Client *oci.Client
	// Harbor enables project browsing via the Harbor API. Optional.
	Harbor *harbor.Client
	// Metadata provides vendor tag metadata such as push/pull times. Optional.
	Metadata meta.Provider
	// Lister lists the repositories of a namespace (GHCR, Docker Hub).
	// Optional; beagle then starts in a namespace instead of the catalog.
	Lister meta.Lister
	// Verifier verifies cosign signatures. Optional; nil disables verification.
	Verifier *sigverify.Verifier
	Version  string
	// Repository and Reference optionally select where beagle starts.
	Repository string
	Reference  string
	// Namespace is where to start with a Lister; the namespace of
	// Repository or the user of the credentials if empty.
	Namespace string

	// Context names the context of the config file in use, if any.
	Context string
	// Contexts are the contexts :ctx lists, from ConfigPath.
	Contexts   []ContextInfo
	ConfigPath string
	// Switch connects to another context and returns the options for it:
	// the connection fields and where to start. Optional.
	Switch func(ctx context.Context, name string) (Options, error)
	// Aliases map command names to commands.
	Aliases map[string]string
	// Skin maps color roles to colors.
	Skin map[string]string
}

type inputMode int

const (
	modeNone inputMode = iota
	modeCommand
	modeFilter
	modeSave
)

// chrome is the number of lines used around the main frame:
// prompt, crumbs and status line.
const chrome = 3

const flashDuration = 4 * time.Second

// savedFlashDuration keeps the result of a save, with the path of the file,
// on screen longer than other messages.
const savedFlashDuration = 15 * time.Second

// App is the root Bubble Tea model.
type App struct {
	env *env
	// root lives as long as the app; each connection's env has a context
	// of its own below it, cancelled when switching contexts.
	root      context.Context
	cancel    context.CancelFunc
	envCancel context.CancelFunc
	// switching names the context being connected to.
	switching string
	opts      Options
	stack     []view
	nextID    int
	width     int
	height    int
	mode      inputMode
	input     textinput.Model
	spinner   spinner.Model
	spin      bool
	help      bool

	flashText  string
	flashLevel flashLevel
	flashSeq   int

	// pending is what the save prompt saves; downloads are the saves in
	// progress. quitArmed is set after q warned that they would be cancelled.
	pending   saveRequest
	downloads []*download
	quitArmed bool
}

// New creates the app.
func New(opts Options) *App {
	if len(opts.Skin) > 0 {
		applySkin(opts.Skin)
	}
	root, cancel := context.WithCancel(context.Background())
	in := textinput.New()
	in.ShowSuggestions = true
	in.PromptStyle = stylePrompt
	in.CompletionStyle = styleMuted
	a := &App{
		root:    root,
		cancel:  cancel,
		opts:    opts,
		input:   in,
		spinner: spinner.New(spinner.WithSpinner(spinner.MiniDot), spinner.WithStyle(styleLogo)),
	}
	a.connect(opts)
	return a
}

// connect sets up the env for the connection in opts.
func (a *App) connect(opts Options) {
	if a.envCancel != nil {
		a.envCancel()
	}
	ctx, cancel := context.WithCancel(a.root)
	a.env = &env{ctx: ctx, client: opts.Client, harbor: opts.Harbor, meta: opts.Metadata, lister: opts.Lister, verifier: opts.Verifier, sboms: find.NewCache()}
	a.envCancel = cancel
}

// Init implements tea.Model.
func (a *App) Init() tea.Cmd {
	return tea.Batch(append(a.start(), a.startSpinner())...)
}

// start pushes the start views: the repositories, the Harbor projects or the
// repositories of a namespace (GHCR, Docker Hub), and the repository and
// manifest beagle was asked to open.
func (a *App) start() []tea.Cmd {
	var cmds []tea.Cmd
	repo := a.env.client.NormalizeRepository(a.opts.Repository)
	switch {
	case a.env.harbor != nil:
		cmds = append(cmds, a.pushView(newProjectsView()))
	case a.env.lister != nil:
		namespace := a.opts.Namespace
		if namespace == "" {
			namespace, _, _ = strings.Cut(repo, "/")
		}
		cmds = append(cmds, a.pushView(newNamespaceView(namespace)))
	default:
		cmds = append(cmds, a.pushView(newReposView()))
	}
	if repo != "" {
		if a.env.harbor != nil {
			project, _, _ := strings.Cut(repo, "/")
			cmds = append(cmds, a.pushView(newProjectReposView(project)))
		}
		cmds = append(cmds, a.pushView(newTagsView(repo)))
		if a.opts.Reference != "" {
			cmds = append(cmds, a.pushView(newManifestView(repo, a.opts.Reference, nil)))
		}
	}
	return cmds
}

// contextSwitchedMsg carries the connection to another context.
type contextSwitchedMsg struct {
	name string
	opts Options
	err  error
}

// switchContext connects to the named context in the background.
func (a *App) switchContext(name string) tea.Cmd {
	if !slices.ContainsFunc(a.opts.Contexts, func(c ContextInfo) bool { return c.Name == name }) || a.opts.Switch == nil {
		return flash(flashError, "unknown context %q, see :ctx", name)
	}
	if a.switching != "" {
		return flash(flashWarn, "still connecting to %s", a.switching)
	}
	a.switching = name
	sw, ctx := a.opts.Switch, a.root
	return tea.Batch(flash(flashInfo, "Connecting to %s…", name), a.startSpinner(), func() tea.Msg {
		opts, err := sw(ctx, name)
		return contextSwitchedMsg{name: name, opts: opts, err: err}
	})
}

// contextSwitched starts over with the new connection, or reports why there
// is none and stays.
func (a *App) contextSwitched(msg contextSwitchedMsg) tea.Cmd {
	a.switching = ""
	if msg.err != nil {
		return flash(flashError, "context %s: %v", msg.name, msg.err)
	}
	n := msg.opts
	a.opts.Client, a.opts.Harbor, a.opts.Metadata, a.opts.Lister, a.opts.Verifier = n.Client, n.Harbor, n.Metadata, n.Lister, n.Verifier
	a.opts.Repository, a.opts.Reference, a.opts.Namespace, a.opts.Context = n.Repository, n.Reference, n.Namespace, msg.name
	a.connect(a.opts)
	a.truncate(0)
	a.help = false
	return tea.Batch(append(a.start(), flash(flashInfo, "Switched to context %s", msg.name))...)
}

func (a *App) top() view { return a.stack[len(a.stack)-1] }

func (a *App) headerHeight() int {
	if a.height < 24 {
		return 1
	}
	return len(logo)
}

// contentSize is the area inside the main frame.
func (a *App) contentSize() (int, int) {
	frameHeight := a.height - a.headerHeight() - chrome
	return max(a.width-2, 1), max(frameHeight-2, 1)
}

func (a *App) pushView(v view) tea.Cmd {
	a.nextID++
	v.setID(a.nextID)
	v.setSize(a.contentSize())
	a.stack = append(a.stack, v)
	a.help = false
	return v.init(a.env)
}

func (a *App) pop() {
	if len(a.stack) > 1 {
		a.truncate(len(a.stack) - 1)
		a.top().setSize(a.contentSize())
	}
}

// truncate leaves the first n views on the stack and closes the others.
func (a *App) truncate(n int) {
	for _, v := range a.stack[n:] {
		if c, ok := v.(closer); ok {
			c.close()
		}
	}
	a.stack = a.stack[:n]
}

func (a *App) anyLoading() bool {
	if a.switching != "" || len(a.downloads) > 0 {
		return true
	}
	for _, v := range a.stack {
		if v.loading() {
			return true
		}
	}
	return false
}

func (a *App) startSpinner() tea.Cmd {
	if a.spin || !a.anyLoading() {
		return nil
	}
	a.spin = true
	return a.spinner.Tick
}

// Update implements tea.Model.
func (a *App) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		a.width, a.height = msg.Width, msg.Height
		w, h := a.contentSize()
		for _, v := range a.stack {
			v.setSize(w, h)
		}
	case tea.KeyMsg:
		var quit bool
		cmd, quit = a.handleKey(msg)
		if quit {
			a.cancel()
			return a, tea.Quit
		}
	case pushMsg:
		cmd = a.pushView(msg.v)
	case popMsg:
		a.pop()
	case saveAskMsg:
		cmd = a.askSave(msg.req)
	case savedMsg:
		cmd = a.saved(msg)
	case switchContextMsg:
		cmd = a.switchContext(msg.name)
	case contextSwitchedMsg:
		cmd = a.contextSwitched(msg)
	case flashMsg:
		a.flashSeq++
		a.flashText, a.flashLevel = sanitize(msg.text, false), msg.level
		seq := a.flashSeq
		cmd = tea.Tick(cmp.Or(msg.duration, flashDuration), func(time.Time) tea.Msg { return clearFlashMsg{seq: seq} })
	case clearFlashMsg:
		if msg.seq == a.flashSeq {
			a.flashText = ""
		}
	case spinner.TickMsg:
		if !a.anyLoading() {
			a.spin = false
			return a, nil
		}
		a.spinner, cmd = a.spinner.Update(msg)
		return a, cmd
	case targeted:
		for _, v := range a.stack {
			if v.id() == msg.target() {
				cmd = v.update(a.env, msg)
				break
			}
		}
	}
	var lazy tea.Cmd
	if len(a.stack) > 0 {
		if l, ok := a.top().(lazyLoader); ok {
			lazy = l.loadVisible(a.env)
		}
	}
	return a, tea.Batch(cmd, lazy, a.startSpinner())
}

func (a *App) handleKey(msg tea.KeyMsg) (tea.Cmd, bool) {
	if key.Matches(msg, keys.ForceQuit) {
		return nil, true
	}
	if a.mode != modeNone {
		return a.handleInput(msg), false
	}
	if a.help {
		if key.Matches(msg, keys.Back, keys.Help, keys.Quit) {
			a.help = false
		}
		return nil, false
	}

	top := a.top()
	f, canFilter := top.(filterable)
	switch {
	case key.Matches(msg, keys.Command):
		a.mode = modeCommand
		a.input.Prompt = ":"
		a.input.Reset()
		a.input.SetSuggestions(a.suggestions())
		return a.input.Focus(), false
	case key.Matches(msg, keys.Filter) && canFilter:
		a.mode = modeFilter
		a.input.Prompt = "/"
		a.input.SetSuggestions(nil)
		a.input.SetValue(f.filter())
		a.input.CursorEnd()
		return a.input.Focus(), false
	case key.Matches(msg, keys.Help):
		a.help = true
		return nil, false
	case key.Matches(msg, keys.Time):
		return a.setRelativeTimes(!relativeTimes), false
	case key.Matches(msg, keys.Back):
		if canFilter && f.filter() != "" {
			f.setFilter("")
			return nil, false
		}
		if b, ok := top.(backer); ok && b.back() {
			return nil, false
		}
		a.pop()
		return nil, false
	case key.Matches(msg, keys.Quit):
		if b, ok := top.(backer); ok && b.back() {
			return nil, false
		}
		if len(a.stack) == 1 {
			return a.quit()
		}
		a.pop()
		return nil, false
	}
	return top.update(a.env, msg), false
}

// quit quits, unless saves are in progress: then the first q only warns
// that quitting cancels them.
func (a *App) quit() (tea.Cmd, bool) {
	if len(a.downloads) > 0 && !a.quitArmed {
		a.quitArmed = true
		return flash(flashWarn, "Saving is in progress: q again quits and cancels it"), false
	}
	return nil, true
}

// askSave opens the prompt for where to save req.
func (a *App) askSave(req saveRequest) tea.Cmd {
	a.pending = req
	a.mode = modeSave
	size := ""
	if req.size >= 0 {
		size = " (" + humanSize(req.size) + ")"
	}
	a.input.Prompt = "save " + sanitize(req.what, false) + size + " to: "
	a.input.SetSuggestions(nil)
	a.input.SetValue(suggestedPath(req.name))
	a.input.CursorEnd()
	return a.input.Focus()
}

func (a *App) handleInput(msg tea.KeyMsg) tea.Cmd {
	switch msg.Type {
	case tea.KeyEsc:
		if a.mode == modeFilter {
			if f, ok := a.top().(filterable); ok {
				f.setFilter("")
			}
		}
		a.mode = modeNone
		a.input.Blur()
		return nil
	case tea.KeyEnter:
		mode, value := a.mode, strings.TrimSpace(a.input.Value())
		a.mode = modeNone
		a.input.Blur()
		switch mode {
		case modeCommand:
			return a.runCommand(value)
		case modeSave:
			return a.startSave(a.pending, value)
		}
		return nil
	}
	var cmd tea.Cmd
	a.input, cmd = a.input.Update(msg)
	if a.mode == modeFilter {
		if f, ok := a.top().(filterable); ok {
			f.setFilter(a.input.Value())
		}
	}
	return cmd
}

var commandNames = []string{"repos", "repo ", "open ", "referrers ", "diff ", "find ", "time", "time age", "time timestamp", "ctx", "help", "quit"}

// builtinCommands are the commands of runCommand; aliases cannot replace them.
var builtinCommands = map[string]bool{
	"q": true, "q!": true, "quit": true, "exit": true, "help": true, "h": true, "?": true,
	"repos": true, "repositories": true, "catalog": true, "projects": true, "project": true, "p": true,
	"repo": true, "tags": true, "cd": true, "open": true, "o": true, "manifest": true,
	"referrers": true, "ref": true, "tree": true, "time": true, "times": true, "diff": true, "compare": true,
	"ctx": true, "context": true, "contexts": true, "find": true,
}

func (a *App) suggestions() []string {
	out := append([]string{}, commandNames...)
	if a.env.harbor != nil {
		out = append(out, "projects", "project ")
	}
	for _, c := range a.opts.Contexts {
		out = append(out, "ctx "+c.Name)
	}
	for _, name := range slices.Sorted(maps.Keys(a.opts.Aliases)) {
		if !builtinCommands[name] {
			out = append(out, name)
		}
	}
	seen := map[string]bool{}
	for _, v := range a.stack {
		switch v := v.(type) {
		case *projectsView:
			for _, n := range v.names() {
				out = append(out, "project "+n)
			}
		case *reposView:
			for _, n := range v.names() {
				if !seen[n] {
					seen[n] = true
					out = append(out, "repo "+n)
				}
			}
		}
	}
	return out
}

// expandAlias replaces an alias at the start of line by its command.
// Aliases expand once and never replace a built-in command.
func (a *App) expandAlias(line string) string {
	name, arg, _ := strings.Cut(line, " ")
	expansion, ok := a.opts.Aliases[name]
	if !ok || builtinCommands[name] {
		return line
	}
	if arg = strings.TrimSpace(arg); arg != "" {
		return strings.TrimSpace(expansion) + " " + arg
	}
	return strings.TrimSpace(expansion)
}

func (a *App) runCommand(line string) tea.Cmd {
	cmd, arg, _ := strings.Cut(a.expandAlias(line), " ")
	arg = strings.TrimSpace(arg)
	switch cmd {
	case "":
		return nil
	case "q", "quit", "exit":
		if _, quit := a.quit(); !quit {
			return flash(flashWarn, "Saving is in progress: :q again quits and cancels it, :q! quits at once")
		}
		a.cancel()
		return tea.Quit
	case "q!":
		a.cancel()
		return tea.Quit
	case "help", "h", "?":
		a.help = true
		return nil
	case "repos", "repositories", "catalog", "projects":
		if cmd == "projects" && a.env.harbor == nil {
			return flash(flashError, "not a Harbor registry, use :repos")
		}
		if arg != "" {
			if a.env.lister == nil {
				return flash(flashError, "this registry lists no namespaces, use :repos")
			}
			return a.pushView(newNamespaceView(arg))
		}
		a.truncate(1)
		a.top().setSize(a.contentSize())
		return a.top().init(a.env)
	case "project", "p":
		if a.env.harbor == nil {
			return flash(flashError, "not a Harbor registry")
		}
		if arg == "" {
			return flash(flashError, "usage: :project <name>")
		}
		return a.pushView(newProjectReposView(arg))
	case "repo", "tags", "cd":
		if arg == "" {
			return flash(flashError, "usage: :repo <name>")
		}
		repo, _, _ := a.splitReference(arg)
		return a.pushView(newTagsView(repo))
	case "open", "o", "manifest":
		repo, ref, err := a.splitReference(arg)
		if err != nil {
			return flashErr(err)
		}
		return a.pushView(newManifestView(repo, ref, nil))
	case "referrers", "ref", "tree":
		repo, ref, err := a.splitReference(arg)
		if err != nil {
			return flashErr(err)
		}
		return a.pushView(newReferrersView(repo, ref, nil))
	case "diff", "compare":
		refs := strings.Fields(arg)
		if len(refs) != 2 {
			return flash(flashError, "usage: :diff <ref> <ref>, e.g. :diff v1.0.0 v1.1.0 or :diff app:v1 app@sha256:…")
		}
		var sides [2]compareRef
		for i, r := range refs {
			repo, ref, err := a.compareReference(r)
			if err != nil {
				return flashErr(err)
			}
			sides[i] = compareRef{repo: repo, ref: ref}
		}
		return a.pushView(newCompareView(sides[0], sides[1]))
	case "find":
		return a.findCommand(arg)
	case "ctx", "context", "contexts":
		if arg != "" {
			return a.switchContext(arg)
		}
		return a.pushView(newContextsView(a.opts.Contexts, a.opts.Context, a.opts.ConfigPath))
	case "time", "times":
		switch arg {
		case "":
			return a.setRelativeTimes(!relativeTimes)
		case "age", "relative":
			return a.setRelativeTimes(true)
		case "timestamp", "timestamps", "absolute":
			return a.setRelativeTimes(false)
		}
		return flash(flashError, "usage: :time [age|timestamp]")
	}
	// Bare references are a shortcut: ":demo/app" or ":demo/app:v1".
	if arg == "" && strings.ContainsAny(cmd, "/:@") {
		repo, ref, err := a.splitReference(cmd)
		if err != nil {
			return a.pushView(newTagsView(repo))
		}
		return a.pushView(newManifestView(repo, ref, nil))
	}
	return flash(flashError, "unknown command %q, press ? for help", cmd)
}

// setRelativeTimes switches all time columns between timestamps and ages.
func (a *App) setRelativeTimes(on bool) tea.Cmd {
	relativeTimes = on
	for _, v := range a.stack {
		if r, ok := v.(rowRefresher); ok {
			r.refreshRows()
		}
	}
	if on {
		return flash(flashInfo, "Times shown as age")
	}
	return flash(flashInfo, "Times shown as timestamps")
}

// splitReference parses repo:tag or repo@digest, optionally prefixed with
// the registry host. err is set when no tag or digest is present.
func (a *App) splitReference(s string) (repo, ref string, err error) {
	s = strings.TrimPrefix(s, a.env.client.Host()+"/")
	if i := strings.Index(s, "@"); i >= 0 {
		return a.env.client.NormalizeRepository(s[:i]), s[i+1:], nil
	}
	if i := strings.LastIndex(s, ":"); i > strings.LastIndex(s, "/") {
		return a.env.client.NormalizeRepository(s[:i]), s[i+1:], nil
	}
	return a.env.client.NormalizeRepository(s), "", fmt.Errorf("%q has no tag or digest", s)
}

// compareReference resolves a reference for :diff: repo:tag, repo@digest or
// just a tag or digest in the repository on screen.
func (a *App) compareReference(s string) (repo, ref string, err error) {
	if repo, ref, err = a.splitReference(s); err == nil {
		return repo, ref, nil
	}
	if current := a.currentRepo(); current != "" && !strings.Contains(s, "/") {
		return current, s, nil
	}
	return "", "", err
}

// currentRepo returns the repository of the topmost view that has one.
func (a *App) currentRepo() string {
	for i := len(a.stack) - 1; i >= 0; i-- {
		switch v := a.stack[i].(type) {
		case *tagsView:
			return v.repo
		case *manifestView:
			return v.repo
		case *referrersView:
			return v.repo
		case *documentView:
			return v.repo
		}
	}
	return ""
}

// View implements tea.Model.
func (a *App) View() string {
	if a.width == 0 || a.height == 0 || len(a.stack) == 0 {
		return ""
	}
	top := a.top()
	cw, ch := a.contentSize()

	title, content := a.frameContent(top, cw, ch)
	sections := []string{
		a.renderHeader(top),
		a.renderPrompt(),
		frame(title, content, a.width, ch+2),
		crumbs(a.crumbNames()),
		a.renderStatus(),
	}
	return strings.Join(sections, "\n")
}

func (a *App) frameContent(top view, w, h int) (string, string) {
	if a.help {
		return frameTitle("help", "", -1, ""), renderHelp(w, h)
	}
	filter := ""
	if f, ok := top.(filterable); ok {
		filter = f.filter()
	}
	return frameTitle(top.title(), top.subject(), top.count(), filter), top.render()
}

func (a *App) crumbNames() []string {
	names := make([]string, len(a.stack))
	for i, v := range a.stack {
		names[i] = v.crumb()
	}
	return names
}

func (a *App) renderHeader(top view) string {
	c := a.env.client
	transport := "https"
	if c.PlainHTTP() {
		transport = "http (plain)"
	}
	registry := c.Host()
	if a.opts.Context != "" {
		registry += " (context " + a.opts.Context + ")"
	}
	if a.headerHeight() == 1 {
		line := styleLogo.Render(" beagle ") + styleLabel.Render("registry: ") + styleValue.Render(registry) +
			styleLabel.Render("  transport: ") + styleValue.Render(transport) + styleMuted.Render("  ? help")
		return ansi.Truncate(line, a.width, "")
	}
	info := [][2]string{
		{"Registry", registry},
		{"Transport", transport},
		{"Auth", c.AuthSource()},
	}
	if h := a.env.harbor; h != nil {
		version := h.Version()
		if version == "" {
			version = "detected (version hidden)"
		}
		info = append(info, [2]string{"Harbor", version})
	}
	if l := a.env.lister; l != nil {
		name, status := l.About()
		info = append(info, [2]string{name, status})
	}
	signatures := "not verified (--no-verify)"
	if v := a.env.verifier; v != nil {
		signatures = "verified via " + v.Source()
	}
	info = append(info, [2]string{"Signatures", signatures}, [2]string{"beagle", a.opts.Version})
	hints := append(top.hints(), hintOf(keys.Command))
	switch top.(type) {
	case searcher:
		hints = append(hints, hint{keys.Filter.Help().Key, "search"})
	case filterable:
		hints = append(hints, hintOf(keys.Filter))
	}
	hints = append(hints, hintOf(keys.Help), hint{"esc", "back"}, hint{"ctrl-c", "quit"})
	return header(info, hints, a.width)
}

func (a *App) renderPrompt() string {
	if a.mode == modeNone {
		return ""
	}
	return " " + a.input.View()
}

func (a *App) renderStatus() string {
	left := ""
	if a.flashText != "" {
		style := styleInfo
		switch a.flashLevel {
		case flashWarn:
			style = styleWarn
		case flashError:
			style = styleError
		}
		left = " " + style.Render(a.flashText)
	}
	right := ""
	if s := a.savingStatus(); s != "" {
		right = a.spinner.View() + styleMuted.Render(" "+sanitize(s, false)+" ")
	} else if a.anyLoading() {
		right = a.spinner.View() + styleMuted.Render(" loading ")
	}
	gap := a.width - lipgloss.Width(left) - lipgloss.Width(right)
	if gap < 1 {
		return ansi.Truncate(left, a.width, "…")
	}
	return left + strings.Repeat(" ", gap) + right
}
