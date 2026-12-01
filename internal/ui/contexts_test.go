package ui

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"oras.land/oras-go/v2/registry/remote/auth"

	"github.com/beagle-oci/beagle/internal/harbor"
	"github.com/beagle-oci/beagle/internal/oci"
	"github.com/beagle-oci/beagle/internal/oci/ocitest"
)

// harborOptions connects to a fake Harbor registry like cmd/beagle does.
func harborOptions(t *testing.T) Options {
	t.Helper()
	r := ocitest.New()
	r.Harbor = &ocitest.HarborAPI{Version: "v2.12.2"}
	ocitest.Seed(r)
	host := r.Start(t)
	client, err := oci.New(host, oci.Options{
		PlainHTTP:  true,
		Credential: func(context.Context, string) (auth.Credential, error) { return auth.EmptyCredential, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	hc, err := harbor.Detect(context.Background(), client.BaseURL(), client.HTTPClient(),
		func(context.Context) (string, string, error) { return "", "", nil })
	if err != nil {
		t.Fatal(err)
	}
	return Options{Client: client, Harbor: hc, Metadata: hc}
}

func TestContexts(t *testing.T) {
	r := ocitest.New()
	ocitest.Seed(r)
	other := harborOptions(t)
	var asked []string
	h := newHarness(t, r, Options{
		Context: "one",
		Contexts: []ContextInfo{
			{Name: "one", Registry: "registry.one", Signatures: "off"},
			{Name: "two", Registry: "harbor.two", Signatures: "Sigstore public good"},
			{Name: "broken", Registry: "broken.example", Signatures: "off"},
		},
		Switch: func(_ context.Context, name string) (Options, error) {
			asked = append(asked, name)
			if name == "broken" {
				return Options{}, errors.New("cannot reach registry broken.example")
			}
			o := other
			o.Repository = "demo/app"
			return o, nil
		},
		Aliases: map[string]string{"app": "open demo/app:v1.0.0", "two": "ctx two", "repos": "ctx broken"},
	})
	h.expect("start", "(context one)", "repositories[2]")

	h.key(":")
	h.typeText("ctx")
	h.key("enter")
	h.expect("contexts", "contexts[3]", "NAME", "REGISTRY", "SIGNATURES", "one (*)", "harbor.two", "Sigstore public good", "<enter>", "switch", "<contexts>")
	h.key("down", "enter")
	screen := h.expect("switched", "(context two)", "Harbor:", "tags(demo/app · harbor)", "Switched to context two")
	if strings.Contains(screen, "<contexts>") || !strings.Contains(screen, "<projects>") {
		t.Fatalf("the views should start over:\n%s", screen)
	}

	h.key(":")
	h.typeText("ctx broken")
	h.key("enter")
	h.expect("failed", "context broken: cannot reach registry broken.example", "(context two)", "tags(demo/app · harbor)")

	h.key(":")
	h.typeText("ctx nope")
	h.key("enter")
	h.expect("unknown", `unknown context "nope", see :ctx`)

	// Aliases expand, with arguments, but never replace built-in commands.
	h.key(":")
	h.typeText("app")
	h.key("enter")
	h.expect("alias", "manifest(demo/app:v1.0.0)")
	if got := h.app.expandAlias("two extra"); got != "ctx two extra" {
		t.Errorf("alias with an argument: %q", got)
	}
	if got := h.app.expandAlias("repos"); got != "repos" {
		t.Errorf("an alias replaced a built-in command: %q", got)
	}
	sugg := h.app.suggestions()
	for _, want := range []string{"ctx", "ctx two", "app", "two"} {
		if !slices.Contains(sugg, want) {
			t.Errorf("suggestions lack %q: %q", want, sugg)
		}
	}
	if n := len(slices.DeleteFunc(slices.Clone(sugg), func(s string) bool { return s != "repos" })); n != 1 {
		t.Errorf("built-in shadowed in suggestions: %q", sugg)
	}
	if !slices.Equal(asked, []string{"two", "broken"}) {
		t.Errorf("switch calls %q", asked)
	}

	// One switch at a time.
	h.app.switching = "two"
	if msg := h.app.switchContext("one")(); msg.(flashMsg).text != "still connecting to two" {
		t.Errorf("concurrent switch: %+v", msg)
	}
	h.app.switching = ""
	h.app.switching = "x"
	if !h.app.anyLoading() {
		t.Error("switching counts as loading")
	}
	h.app.switching = ""
}

func TestContextsWithoutConfig(t *testing.T) {
	r := ocitest.New()
	ocitest.Seed(r)
	h := newHarness(t, r, Options{})
	h.key(":")
	h.typeText("ctx")
	h.key("enter")
	h.expect("empty", "contexts[0]", "No contexts.", "~/.config/beagle/config.yaml")
	h.key(":")
	h.typeText("ctx prod")
	h.key("enter")
	h.expect("unknown", `unknown context "prod"`)
	if screen := h.screen("header"); strings.Contains(screen, "(context") {
		t.Errorf("no context in the header:\n%s", screen)
	}

	v := newContextsView(nil, "", "/etc/beagle.yaml")
	v.setSize(80, 10)
	if !strings.Contains(v.render(), "/etc/beagle.yaml") {
		t.Error("the config path in the hint")
	}
	if cmd := v.update(&env{}, tea.KeyMsg{Type: tea.KeyEnter}); cmd != nil {
		t.Error("enter without contexts")
	}
}

func TestSkin(t *testing.T) {
	saved := map[string]lipgloss.Color{}
	for role, c := range skinColors {
		saved[role] = *c
	}
	t.Cleanup(func() {
		for role, c := range saved {
			*skinColors[role] = c
		}
		buildStyles()
	})

	r := ocitest.New()
	ocitest.Seed(r)
	newHarness(t, r, Options{Skin: map[string]string{"value": "#1e1e1e", "selection": "39", "unknown": "1"}})
	if colorValue != "#1e1e1e" || colorSelectBg != "39" {
		t.Fatalf("palette %s %s", colorValue, colorSelectBg)
	}
	if styleValue.GetForeground() != lipgloss.Color("#1e1e1e") || styleRow.GetForeground() != lipgloss.Color("#1e1e1e") ||
		styleSelected.GetBackground() != lipgloss.Color("39") {
		t.Error("styles were not rebuilt")
	}
}
