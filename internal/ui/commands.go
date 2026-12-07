package ui

import (
	"cmp"
	"path"
	"slices"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/oci"
	"github.com/beagle-oci/beagle/internal/sigverify"
)

// beagle only reads. C offers ready-made commands for the tools that act
// on what is selected: pull it, verify it like beagle does, install a chart,
// download an attestation. beagle never runs them; it copies them.

// shellCommand is a command line for another tool.
type shellCommand struct {
	tool, purpose, line string
}

// commandTarget is what the commands are about.
type commandTarget struct {
	host, repo string
	// tag is set if the manifest was reached by a tag.
	tag    string
	digest digest.Digest
	kind   oci.Kind
	// subject is the manifest that attached content is about.
	subject digest.Digest
	// predicates are the predicate types of cosign attestations.
	predicates []string
	// notation is set for a Notation signature.
	notation bool
	// plainHTTP and insecure describe how to reach the registry.
	plainHTTP, insecure bool
	// checks verify signatures like beagle.
	checks []sigverify.CosignCheck
}

func (t commandTarget) at(d digest.Digest) string { return t.host + "/" + t.repo + "@" + d.String() }

// helmRef is the chart's oci:// URL. Helm wants Docker Hub's registry by
// the name of its API.
func (t commandTarget) helmRef() string {
	host := t.host
	if host == "docker.io" {
		host = "registry-1.docker.io"
	}
	return "oci://" + host + "/" + t.repo
}

// transportFlags are the flags a tool needs for a registry over plain HTTP
// or with an untrusted certificate.
func (t commandTarget) transportFlags(tool string) []string {
	var flags []string
	add := func(ok bool, flag string) {
		if ok {
			flags = append(flags, flag)
		}
	}
	switch tool {
	case "cosign":
		add(t.plainHTTP, "--allow-http-registry")
		add(t.insecure, "--allow-insecure-registry")
	case "oras":
		add(t.plainHTTP, "--plain-http")
		add(t.insecure, "--insecure")
	case "crane":
		add(t.plainHTTP || t.insecure, "--insecure")
	case "helm":
		add(t.plainHTTP, "--plain-http")
		add(t.insecure, "--insecure-skip-tls-verify")
	case "notation":
		add(t.plainHTTP, "--insecure-registry")
	}
	return flags
}

// command builds the line tool sub... [transport flags] args..., quoting
// what the shell would split.
func (t commandTarget) command(tool, purpose string, sub []string, args ...string) shellCommand {
	words := append([]string{tool}, sub...)
	words = append(words, t.transportFlags(tool)...)
	words = append(words, args...)
	for i, w := range words {
		words[i] = shellQuote(w)
	}
	return shellCommand{tool: tool, purpose: purpose, line: strings.Join(words, " ")}
}

// shellQuote quotes s for POSIX shells unless it consists of characters
// that need no quoting.
func shellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@%+=:,./_-") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// isAttached reports whether a kind is content attached to another manifest.
func isAttached(k oci.Kind) bool {
	switch k {
	case oci.KindSignature, oci.KindAttestation, oci.KindSBOM, oci.KindVulnReport, oci.KindVEX:
		return true
	}
	return false
}

// commands lists what other tools can do with the target.
func (t commandTarget) commands() []shellCommand {
	ref := t.at(t.digest)
	var cmds []shellCommand
	switch {
	case t.kind == oci.KindImage || t.kind == oci.KindIndex:
		if t.tag != "" {
			cmds = append(cmds, t.command("docker", "pull the tag", []string{"pull"}, t.host+"/"+t.repo+":"+t.tag))
		}
		cmds = append(cmds, t.command("docker", "pull exactly this manifest", []string{"pull"}, ref))
	case t.kind == oci.KindHelmChart && t.tag != "":
		// helm push stores the + of a version as _ in the tag.
		version := strings.ReplaceAll(t.tag, "_", "+")
		cmds = append(cmds,
			t.command("helm", "download the chart", []string{"pull"}, t.helmRef(), "--version", version),
			t.command("helm", "print its default values", []string{"show", "values"}, t.helmRef(), "--version", version),
			t.command("helm", "install it", []string{"install"}, path.Base(t.repo), t.helmRef(), "--version", version),
		)
	}
	if isAttached(t.kind) {
		cmds = append(cmds, t.command("oras", "download its files", []string{"pull"}, ref))
		if t.subject != "" {
			subject := t.at(t.subject)
			for _, p := range t.predicates {
				for _, c := range t.checks {
					cmds = append(cmds, t.command("cosign", "verify the attestation, "+c.Name,
						[]string{"verify-attestation"}, append(append([]string{"--type", p}, c.Flags...), subject)...))
				}
			}
			switch {
			case t.kind == oci.KindSignature && t.notation:
				cmds = append(cmds, t.command("notation", "verify the signed manifest", []string{"verify"}, subject))
			case t.kind == oci.KindSignature:
				for _, c := range t.checks {
					cmds = append(cmds, t.command("cosign", "verify the signed manifest, "+c.Name,
						[]string{"verify"}, append(slices.Clone(c.Flags), subject)...))
				}
			}
		}
	} else {
		for _, c := range t.checks {
			cmds = append(cmds, t.command("cosign", "verify the signatures, "+c.Name,
				[]string{"verify"}, append(slices.Clone(c.Flags), ref)...))
		}
		cmds = append(cmds,
			t.command("notation", "verify Notation signatures", []string{"verify"}, ref),
			t.command("cosign", "list signatures, attestations, SBOMs", []string{"tree"}, ref),
			t.command("oras", "list the referrers", []string{"discover"}, ref),
		)
	}
	return append(cmds, t.command("crane", "print the manifest", []string{"manifest"}, ref))
}

// cosignPredicates returns the predicate types of the cosign attestations
// in m: of a Sigstore bundle, or of each layer of a legacy .att tag. A
// cosign v3 signature is a bundle too, with the cosign/sign predicate; it is
// checked with cosign verify. BuildKit attestations are not signed, so
// cosign cannot verify them.
func cosignPredicates(m *oci.Manifest) []string {
	var out []string
	add := func(p string) {
		if p != "" && p != oci.PredicateCosignSign && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	add(cmp.Or(m.Descriptor.Annotations[oci.AnnotationSigstorePredicateType], m.Annotations[oci.AnnotationSigstorePredicateType]))
	for _, l := range m.Layers {
		add(l.Annotations[oci.AnnotationPredicateType])
	}
	return out
}

// tagOf returns reference if it is a tag, not a digest.
func tagOf(reference string) string {
	if _, err := digest.Parse(reference); err == nil {
		return ""
	}
	return reference
}

// isNotationSignature reports whether m is a Notation signature.
func isNotationSignature(m *oci.Manifest) bool {
	return m.EffectiveArtifactType() == "application/vnd.cncf.notary.signature"
}

// commandsView lists commands for a manifest; enter copies one.
type commandsView struct {
	baseView
	repo, reference string
	desc            *ocispec.Descriptor
	// about is what the manifest is attached to, if the caller knows.
	about digest.Digest
	list  *list[shellCommand]
}

type commandsLoadedMsg struct {
	viewID int
	cmds   []shellCommand
	err    error
}

func (m commandsLoadedMsg) target() int { return m.viewID }

// newCommandsView lists commands for the manifest reached by reference, a
// tag or digest; desc, if known, keeps the annotations of a referrer.
// about may name what the manifest is attached to.
func newCommandsView(repo, reference string, desc *ocispec.Descriptor, about digest.Digest) *commandsView {
	v := &commandsView{repo: repo, reference: reference, desc: desc, about: about}
	v.list = newList(
		[]column{{title: "TOOL", max: 9}, {title: "FOR", max: 44}, {title: "COMMAND", flex: 1}},
		func(c shellCommand) []string { return []string{c.tool, c.purpose, c.line} },
		func(shellCommand) lipgloss.Style { return styleRow },
	)
	return v
}

func (v *commandsView) crumb() string   { return "commands" }
func (v *commandsView) title() string   { return "commands" }
func (v *commandsView) subject() string { return refString(v.repo, v.reference) }
func (v *commandsView) count() int      { return v.list.count() }

func (v *commandsView) hints() []hint {
	return []hint{{"enter", "copy and go back"}, {"c", "copy"}}
}

func (v *commandsView) setSize(w, h int) {
	v.baseView.setSize(w, h)
	v.layout()
}

// layout leaves room below the table for the whole selected command.
func (v *commandsView) layout() {
	v.list.setSize(v.width, max(v.height-lipgloss.Height(v.preview())-1, 3))
}

func (v *commandsView) setFilter(f string) { v.list.setFilter(f); v.layout() }
func (v *commandsView) filter() string     { return v.list.filter }

func (v *commandsView) init(e *env) tea.Cmd {
	v.busy, v.err = true, nil
	id, repo, ref, desc, about := v.id(), v.repo, v.reference, v.desc, v.about
	c, verifier := e.client, e.verifier
	return func() tea.Msg {
		ctx, cancel := e.timeout()
		defer cancel()
		var m *oci.Manifest
		var err error
		if desc != nil {
			m, err = c.FetchManifest(ctx, repo, *desc)
		} else {
			m, err = c.FetchManifestReference(ctx, repo, ref)
		}
		if err != nil {
			return commandsLoadedMsg{viewID: id, err: err}
		}
		t := commandTarget{
			host: c.Host(), repo: repo, tag: tagOf(ref), digest: m.Descriptor.Digest, kind: oci.ClassifyManifest(m),
			subject: about, predicates: cosignPredicates(m), notation: isNotationSignature(m),
			plainHTTP: c.PlainHTTP(), insecure: c.Insecure(), checks: verifier.CosignChecks(repo),
		}
		if t.subject == "" {
			t.subject, _ = documentSubject(m, ref)
		}
		return commandsLoadedMsg{viewID: id, cmds: t.commands()}
	}
}

func (v *commandsView) update(e *env, msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case commandsLoadedMsg:
		v.busy, v.err = false, msg.err
		v.list.setItems(msg.cmds)
		v.layout()
	case tea.KeyMsg:
		c, ok := v.list.selected()
		switch {
		case key.Matches(msg, keys.Open) && ok:
			copyToClipboard(c.line)
			return tea.Batch(func() tea.Msg { return popMsg{} }, flash(flashInfo, "Copied %s", c.line))
		case key.Matches(msg, keys.Copy) && ok:
			copyToClipboard(c.line)
			return flash(flashInfo, "Copied %s", c.line)
		case key.Matches(msg, keys.Reload):
			return v.init(e)
		default:
			v.list.update(msg)
			v.layout()
		}
	}
	return nil
}

// preview shows the selected command in full, wrapped.
func (v *commandsView) preview() string {
	c, ok := v.list.selected()
	if !ok {
		return ""
	}
	return lipgloss.NewStyle().PaddingLeft(1).Render(styleValue.Render(ansi.Wrap(sanitize(c.line, false), max(v.width-2, 20), " ")))
}

func (v *commandsView) render() string {
	switch {
	case v.err != nil:
		return centered(v.width, v.height, styleError.Render(v.err.Error()))
	case v.busy && len(v.list.items) == 0:
		return centered(v.width, v.height, styleMuted.Render("Loading…"))
	}
	return v.list.view() + "\n\n" + v.preview()
}
