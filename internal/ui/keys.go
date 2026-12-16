package ui

import (
	"strings"

	"github.com/charmbracelet/bubbles/key"
)

type keyMap struct {
	Quit      key.Binding
	ForceQuit key.Binding
	Back      key.Binding
	Help      key.Binding
	Command   key.Binding
	Filter    key.Binding
	NextMatch key.Binding
	PrevMatch key.Binding
	Reload    key.Binding
	Time      key.Binding

	Up       key.Binding
	Down     key.Binding
	PageUp   key.Binding
	PageDown key.Binding
	Top      key.Binding
	Bottom   key.Binding
	Left     key.Binding
	Right    key.Binding

	Open      key.Binding
	Referrers key.Binding
	Raw       key.Binding
	Subject   key.Binding
	Copy      key.Binding
	Commands  key.Binding
	Save      key.Binding
	SaveAll   key.Binding
	View      key.Binding
	Files     key.Binding
	NextTable key.Binding
	PrevTable key.Binding
	Mark      key.Binding
	Compare   key.Binding
	ToggleAll key.Binding
	Sort      key.Binding
}

var keys = keyMap{
	Quit:      key.NewBinding(key.WithKeys("q"), key.WithHelp("q", "back / quit")),
	ForceQuit: key.NewBinding(key.WithKeys("ctrl+c"), key.WithHelp("ctrl-c", "quit")),
	Back:      key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "back / clear filter")),
	Help:      key.NewBinding(key.WithKeys("?"), key.WithHelp("?", "help")),
	Command:   key.NewBinding(key.WithKeys(":"), key.WithHelp(":", "command")),
	Filter:    key.NewBinding(key.WithKeys("/"), key.WithHelp("/", "filter")),
	NextMatch: key.NewBinding(key.WithKeys("n"), key.WithHelp("n/N", "next/previous match")),
	PrevMatch: key.NewBinding(key.WithKeys("N")),
	Reload:    key.NewBinding(key.WithKeys("ctrl+r"), key.WithHelp("ctrl-r", "reload")),
	Time:      key.NewBinding(key.WithKeys("t"), key.WithHelp("t", "timestamps / age")),

	Up:       key.NewBinding(key.WithKeys("up", "k"), key.WithHelp("↑/k", "up")),
	Down:     key.NewBinding(key.WithKeys("down", "j"), key.WithHelp("↓/j", "down")),
	PageUp:   key.NewBinding(key.WithKeys("pgup", "ctrl+b"), key.WithHelp("pgup", "page up")),
	PageDown: key.NewBinding(key.WithKeys("pgdown", "ctrl+f", " "), key.WithHelp("pgdn", "page down")),
	Top:      key.NewBinding(key.WithKeys("home", "g"), key.WithHelp("g", "top")),
	Bottom:   key.NewBinding(key.WithKeys("end", "G"), key.WithHelp("G", "bottom")),
	Left:     key.NewBinding(key.WithKeys("left", "h"), key.WithHelp("←/h", "scroll left")),
	Right:    key.NewBinding(key.WithKeys("right", "l"), key.WithHelp("→/l", "scroll right")),

	Open:      key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "open")),
	Referrers: key.NewBinding(key.WithKeys("r"), key.WithHelp("r", "referrers")),
	Raw:       key.NewBinding(key.WithKeys("y"), key.WithHelp("y", "raw JSON")),
	Subject:   key.NewBinding(key.WithKeys("s"), key.WithHelp("s", "go to subject")),
	Copy:      key.NewBinding(key.WithKeys("c"), key.WithHelp("c", "copy reference")),
	Commands:  key.NewBinding(key.WithKeys("C"), key.WithHelp("C", "copy a command")),
	Save:      key.NewBinding(key.WithKeys("p"), key.WithHelp("p", "save to a file")),
	SaveAll:   key.NewBinding(key.WithKeys("P"), key.WithHelp("P", "save as an OCI layout")),
	View:      key.NewBinding(key.WithKeys("v"), key.WithHelp("v", "view content (SBOM, report, chart)")),
	Files:     key.NewBinding(key.WithKeys("f"), key.WithHelp("f", "files of an image")),
	NextTable: key.NewBinding(key.WithKeys("tab"), key.WithHelp("tab", "next table (shift+tab: previous)")),
	PrevTable: key.NewBinding(key.WithKeys("shift+tab"), key.WithHelp("shift+tab", "previous table")),
	Mark:      key.NewBinding(key.WithKeys(" "), key.WithHelp("space", "mark tag")),
	Compare:   key.NewBinding(key.WithKeys("d"), key.WithHelp("d", "compare with mark")),
	ToggleAll: key.NewBinding(key.WithKeys("a"), key.WithHelp("a", "show/hide sha256-* tags, resolved findings")),
	Sort:      key.NewBinding(key.WithKeys("o"), key.WithHelp("o", "sort: registry/version/newest/name")),
}

// hint is a key shown in the header.
type hint struct {
	key  string
	desc string
}

// viewHint shows v and f together in the help, which has no room for one
// more line.
func viewHint() hint {
	return hint{keys.View.Help().Key + "/" + keys.Files.Help().Key, "view content (SBOM, report, chart) / files"}
}

// copyHint shows c and C together; the header and the help have no room
// for one more line.
func copyHint() hint {
	return hint{keys.Copy.Help().Key + "/" + keys.Commands.Help().Key, "copy reference / a command"}
}

// copySaveHint adds p and P to copyHint in the help, which has no room for
// one more line.
func copySaveHint() hint {
	return hint{
		strings.Join([]string{keys.Copy.Help().Key, keys.Commands.Help().Key, keys.Save.Help().Key, keys.SaveAll.Help().Key}, "/"),
		"copy ref / command · save / OCI layout",
	}
}

func hintOf(b key.Binding) hint {
	h := b.Help()
	return hint{key: h.Key, desc: h.Desc}
}
