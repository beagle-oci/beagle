package content

import (
	"cmp"
	"encoding/json"
	"fmt"
	"strings"
)

// material is an input of a build: source repository, base image, ...
type material struct {
	URI    string            `json:"uri"`
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

func (m material) digest() string {
	for _, alg := range sortedKeys(m.Digest) {
		hex := m.Digest[alg]
		return alg + ":" + hex[:min(len(hex), 12)]
	}
	return ""
}

// commit returns the git commit of a material, if it names one.
func (m material) commit() string {
	return cmp.Or(m.Digest["gitCommit"], m.Digest["sha1"])
}

func provenanceDocument(version string, fields []Field, materials []material) *Document {
	doc := &Document{
		Type:  "Provenance (SLSA " + version + ")",
		Table: Table{Item: "materials", Columns: []Column{{Title: "MATERIAL"}, {Title: "DIGEST", Max: 24}}},
	}
	for _, m := range materials {
		uri := cmp.Or(m.URI, m.Name)
		doc.Rows = append(doc.Rows, Row{Cells: []string{uri, m.digest()}, Copy: uri})
	}
	doc.Fields = append(fields, Field{Label: "Materials", Value: fmt.Sprint(len(materials))})
	return doc
}

func parseProvenance(predicateType string, data []byte) (*Document, error) {
	version := strings.TrimPrefix(predicateType, "https://slsa.dev/provenance/")
	if strings.HasPrefix(version, "v0.") {
		return parseProvenanceV02(version, data)
	}
	return parseProvenanceV1(version, data)
}

// parseProvenanceV1 reads SLSA v1 provenance, e.g. from GitHub's
// attest-build-provenance or BuildKit.
func parseProvenanceV1(version string, data []byte) (*Document, error) {
	var p struct {
		BuildDefinition struct {
			BuildType          string `json:"buildType"`
			ExternalParameters struct {
				// GitHub Actions
				Workflow struct {
					Repository string `json:"repository"`
					Path       string `json:"path"`
					Ref        string `json:"ref"`
				} `json:"workflow"`
				// BuildKit
				ConfigSource struct {
					URI  string `json:"uri"`
					Path string `json:"path"`
				} `json:"configSource"`
			} `json:"externalParameters"`
			ResolvedDependencies []material `json:"resolvedDependencies"`
		} `json:"buildDefinition"`
		RunDetails struct {
			Builder struct {
				ID string `json:"id"`
			} `json:"builder"`
			Metadata struct {
				InvocationID string `json:"invocationId"`
				StartedOn    string `json:"startedOn"`
				FinishedOn   string `json:"finishedOn"`
			} `json:"metadata"`
		} `json:"runDetails"`
	}
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("SLSA provenance: %w", err)
	}
	bd, rd := p.BuildDefinition, p.RunDetails
	fields := field("Builder", rd.Builder.ID)
	fields = append(fields, field("Build type", bd.BuildType)...)
	if w := bd.ExternalParameters.Workflow; w.Repository != "" {
		fields = append(fields, field("Source", strings.TrimSpace(w.Repository+" "+w.Ref))...)
		fields = append(fields, field("Workflow", w.Path)...)
	}
	if c := bd.ExternalParameters.ConfigSource; c.URI != "" || c.Path != "" {
		fields = append(fields, field("Config", strings.TrimSpace(c.URI+" "+c.Path))...)
	}
	for _, d := range bd.ResolvedDependencies {
		if c := d.commit(); c != "" {
			fields = append(fields, field("Commit", c)...)
			break
		}
	}
	fields = append(fields, field("Invocation", rd.Metadata.InvocationID)...)
	fields = append(fields, timeField("Started", rd.Metadata.StartedOn)...)
	fields = append(fields, timeField("Finished", rd.Metadata.FinishedOn)...)
	return provenanceDocument(version, fields, bd.ResolvedDependencies), nil
}

// parseProvenanceV02 reads SLSA v0.1/v0.2 provenance, e.g. from BuildKit
// (docker buildx --provenance) or older cosign attestations.
func parseProvenanceV02(version string, data []byte) (*Document, error) {
	var p struct {
		Builder struct {
			ID string `json:"id"`
		} `json:"builder"`
		BuildType  string `json:"buildType"`
		Invocation struct {
			ConfigSource struct {
				URI        string            `json:"uri"`
				Digest     map[string]string `json:"digest"`
				EntryPoint string            `json:"entryPoint"`
			} `json:"configSource"`
			Environment map[string]any `json:"environment"`
		} `json:"invocation"`
		Metadata struct {
			InvocationID string `json:"buildInvocationId"`
			StartedOn    string `json:"buildStartedOn"`
			FinishedOn   string `json:"buildFinishedOn"`
		} `json:"metadata"`
		Materials []material `json:"materials"`
	}
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("SLSA provenance: %w", err)
	}
	cs := p.Invocation.ConfigSource
	fields := field("Builder", p.Builder.ID)
	fields = append(fields, field("Build type", p.BuildType)...)
	source := cs.URI
	if c := (material{Digest: cs.Digest}).commit(); c != "" {
		source = strings.TrimSpace(source + " @ " + c)
	}
	fields = append(fields, field("Source", source)...)
	fields = append(fields, field("Entry point", cs.EntryPoint)...)
	if platform, ok := p.Invocation.Environment["platform"].(string); ok {
		fields = append(fields, field("Platform", platform)...)
	}
	fields = append(fields, field("Invocation", p.Metadata.InvocationID)...)
	fields = append(fields, timeField("Started", p.Metadata.StartedOn)...)
	fields = append(fields, timeField("Finished", p.Metadata.FinishedOn)...)
	return provenanceDocument(version, fields, p.Materials), nil
}
