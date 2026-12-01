package ui

import (
	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// ContextInfo describes a context of the config file for :ctx.
type ContextInfo struct {
	Name     string
	Registry string
	// Signatures sums up how the context verifies signatures.
	Signatures string
}

// contextsView lists the contexts of the config file; enter switches to one.
type contextsView struct {
	baseView
	configPath string
	list       *list[ContextInfo]
}

// switchContextMsg asks the app to connect to another context.
type switchContextMsg struct{ name string }

func newContextsView(contexts []ContextInfo, current, configPath string) *contextsView {
	v := &contextsView{configPath: configPath}
	v.list = newList(
		[]column{{title: "NAME", max: 24}, {title: "REGISTRY", flex: 1}, {title: "SIGNATURES", flex: 1}},
		func(c ContextInfo) []string {
			name := c.Name
			if c.Name == current {
				name += " (*)"
			}
			return []string{name, c.Registry, c.Signatures}
		},
		func(c ContextInfo) lipgloss.Style {
			if c.Name == current {
				return styleSigned
			}
			return styleRow
		},
	)
	v.list.setItems(contexts)
	return v
}

func (v *contextsView) crumb() string { return "contexts" }
func (v *contextsView) title() string { return "contexts" }
func (v *contextsView) count() int    { return v.list.count() }

func (v *contextsView) hints() []hint { return []hint{{"enter", "switch"}} }

func (v *contextsView) setSize(w, h int) {
	v.baseView.setSize(w, h)
	v.list.setSize(w, h)
}

func (v *contextsView) setFilter(f string) { v.list.setFilter(f) }
func (v *contextsView) filter() string     { return v.list.filter }

func (v *contextsView) init(*env) tea.Cmd { return nil }

func (v *contextsView) update(_ *env, msg tea.Msg) tea.Cmd {
	if msg, ok := msg.(tea.KeyMsg); ok {
		if key.Matches(msg, keys.Open) {
			if c, ok := v.list.selected(); ok {
				return func() tea.Msg { return switchContextMsg{name: c.Name} }
			}
			return nil
		}
		v.list.update(msg)
	}
	return nil
}

func (v *contextsView) render() string {
	if len(v.list.items) > 0 {
		return v.list.view()
	}
	where := "~/.config/beagle/config.yaml"
	if v.configPath != "" {
		where = v.configPath
	}
	return centered(v.width, v.height,
		styleMuted.Render("No contexts."),
		"",
		styleValue.Render("Add them to ")+stylePrompt.Render(where)+styleValue.Render(", see the README."),
	)
}
