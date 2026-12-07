package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// demoChart is a chart as helm package builds it, with what the chart view
// shows: dependencies, documented values, templates, a CRD, a test and a
// README. Version 0.2.0 adds an ingress.
type demoChart struct {
	version, appVersion string
	ingress             bool
}

// metadata is Chart.yaml as JSON, which helm push also stores as the
// config of the chart manifest.
func (c demoChart) metadata() map[string]any {
	return map[string]any{
		"apiVersion": "v2", "name": "demo", "version": c.version, "appVersion": c.appVersion,
		"type": "application", "description": "The beagle demo app: a small web service with a cache.",
		"kubeVersion": ">=1.28.0-0", "home": "https://github.com/beagle-oci/beagle",
		"sources":     []string{"https://github.com/beagle-oci/demo"},
		"keywords":    []string{"demo", "web", "beagle"},
		"maintainers": []map[string]string{{"name": "beagle demo", "email": "security@beagle.example"}},
		"dependencies": []map[string]any{
			{"name": "redis", "version": "~20.1", "repository": "oci://registry-1.docker.io/bitnamicharts", "condition": "cache.enabled", "alias": "cache"},
			{"name": "common", "version": "2.x.x", "repository": "oci://registry-1.docker.io/bitnamicharts", "tags": []string{"bitnami-common"}},
		},
	}
}

func (c demoChart) chartYAML() string {
	return fmt.Sprintf(`apiVersion: v2
name: demo
version: %s
appVersion: %q
type: application
description: "The beagle demo app: a small web service with a cache."
kubeVersion: ">=1.28.0-0"
home: https://github.com/beagle-oci/beagle
sources:
  - https://github.com/beagle-oci/demo
keywords: [demo, web, beagle]
maintainers:
  - name: beagle demo
    email: security@beagle.example
dependencies:
  - name: redis
    version: ~20.1
    repository: oci://registry-1.docker.io/bitnamicharts
    condition: cache.enabled
    alias: cache
  - name: common
    version: 2.x.x
    repository: oci://registry-1.docker.io/bitnamicharts
    tags: [bitnami-common]
`, c.version, c.appVersion)
}

func (c demoChart) valuesYAML() string {
	v := `# Default values for demo.
# This is a YAML-formatted file.

# -- Number of demo pods
replicaCount: 2

image:
  # -- Image repository
  repository: registry.example/demo/app
  # -- Overrides the image tag, which defaults to the appVersion
  tag: ""
  pullPolicy: IfNotPresent

# -- Image pull secrets for a private registry
imagePullSecrets: []

service:
  type: ClusterIP
  port: 8080  # the port the app listens on

# -- Settings of the Redis cache (the cache subchart)
cache:
  enabled: true
  architecture: standalone
  auth:
    # -- Use an existing secret for the password
    existingSecret: ""

# resources:
#   limits:
#     cpu: 100m
#     memory: 128Mi
resources: {}

podAnnotations:
  prometheus.io/scrape: "true"
  prometheus.io/port: "8080"

tolerations: []
`
	if c.ingress {
		v += `
# -- Ingress for the demo UI
ingress:
  enabled: false
  className: nginx
  hosts:
    - host: demo.example
      paths:
        - path: /
          pathType: Prefix
  tls: []
`
	}
	return v
}

func (c demoChart) readme() string {
	return fmt.Sprintf(`# demo

![Version: %s](https://img.shields.io/badge/Version-%s-informational) ![AppVersion: %s](https://img.shields.io/badge/AppVersion-%s-informational)

The beagle demo app: a small web service with a cache. This chart is what
make seed pushes to show beagle's chart view; it deploys nothing real.

## Installing

    helm install demo oci://registry.example/demo/chart --version %s

## Values

See values.yaml, or press v on the chart in beagle.
`, c.version, c.version, c.appVersion, c.appVersion, c.version)
}

// archive packs the chart under demo/, like helm package.
func (c demoChart) archive() ([]byte, error) {
	files := map[string]string{
		"Chart.yaml": c.chartYAML(),
		"Chart.lock": `dependencies:
- name: redis
  repository: oci://registry-1.docker.io/bitnamicharts
  version: 20.1.7
- name: common
  repository: oci://registry-1.docker.io/bitnamicharts
  version: 2.26.0
digest: sha256:3f1d2c4b5a69788766554433221100ffeeddccbbaa99887766554433221100ff
generated: "2026-11-20T10:00:00Z"
`,
		"values.yaml":                   c.valuesYAML(),
		"values.schema.json":            `{"$schema": "http://json-schema.org/draft-07/schema#", "type": "object"}`,
		"README.md":                     c.readme(),
		".helmignore":                   ".git/\n*.tmp\n",
		"templates/_helpers.tpl":        `{{- define "demo.fullname" -}}{{ .Release.Name }}-demo{{- end -}}`,
		"templates/deployment.yaml":     "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ include \"demo.fullname\" . }}\n",
		"templates/service.yaml":        "apiVersion: v1\nkind: Service\nmetadata:\n  name: {{ include \"demo.fullname\" . }}\n",
		"templates/NOTES.txt":           "The demo app runs as {{ include \"demo.fullname\" . }}.\n",
		"templates/tests/test-get.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: test-get\n  annotations:\n    helm.sh/hook: test\n",
		"crds/greetings.yaml":           "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata:\n  name: greetings.demo.example\n",
	}
	if c.ingress {
		files["templates/ingress.yaml"] = "{{- if .Values.ingress.enabled }}\napiVersion: networking.k8s.io/v1\nkind: Ingress\n{{- end }}\n"
	}
	// A vendored library chart, which the files view opens as a chart.
	common, err := packChart("common", map[string]string{
		"Chart.yaml":            "apiVersion: v2\nname: common\nversion: 2.26.0\ntype: library\ndescription: Helpers shared by the demo charts\n",
		"values.yaml":           "# -- Labels added to every resource\ncommonLabels: {}\n",
		"templates/_names.tpl":  `{{- define "common.names.name" -}}{{ .Chart.Name }}{{- end -}}`,
		"templates/_labels.tpl": `{{- define "common.labels.standard" -}}app.kubernetes.io/name: {{ include "common.names.name" . }}{{- end -}}`,
		"README.md":             "# common\n\nA library chart: helpers only, no resources.\n",
	})
	if err != nil {
		return nil, err
	}
	files["charts/common-2.26.0.tgz"] = string(common)
	return packChart("demo", files)
}

// packChart packs files under dir/, like helm package.
func packChart(dir string, files map[string]string) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	now := time.Now()
	for _, n := range names {
		h := &tar.Header{Name: dir + "/" + n, Mode: 0o644, Size: int64(len(files[n])), ModTime: now, Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if _, err := tw.Write([]byte(files[n])); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// config is the chart manifest's config: Chart.yaml as JSON.
func (c demoChart) config() []byte {
	b, err := json.Marshal(c.metadata())
	if err != nil {
		panic(err)
	}
	return b
}

// demoCharts are the versions make seed pushes, oldest first.
var demoCharts = []demoChart{
	{version: "0.1.0", appVersion: "0.9.0"},
	{version: "0.2.0", appVersion: "1.0.0", ingress: true},
}

func chartName(c demoChart) string {
	return strings.Join([]string{"demo", c.version}, "-") + ".tgz"
}
