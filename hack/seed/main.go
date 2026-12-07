// Command seed pushes demo content to a registry so beagle has something to
// show during development: a multi-platform image with signatures, an SBOM,
// attestations, scan results, cosign legacy tags, Helm charts and a generic
// artifact.
//
// The signatures are real, made by a virtual Sigstore instance. Its trusted
// root is written to bin/demo-trusted-root.json; pass it to beagle with
// --sigstore-root (make run-demo) to see them verified. v0.9.0 carries a
// signature from another instance, which shows up as invalid. chart:0.2.0 is
// signed with a key whose public half goes to bin/demo-cosign.pub (--key).
// docs:latest is validly signed by someone other than release@beagle.example,
// which make run-demo expects: it shows up as untrusted.
//
// The amd64 image of v1.0.0 also carries a Notation signature from a demo
// certificate authority. Its trust store and a trust policy for the app
// repository go to bin/demo-notation (--notation-config).
//
// The SBOMs, provenance, scan reports and VEX documents (documents.go) are
// shaped like the output of syft, BuildKit, GitHub Actions, Trivy and vexctl,
// for the content viewer. v1.1.0-rc.1 carries them the way docker buildx
// does, in an attestation manifest inside the index.
//
// Usage:
//
//	go run ./hack/seed localhost:5050
//	go run ./hack/seed --plain-http=false registry.example.com
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509/pkix"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"
	"oras.land/oras-go/v2/registry/remote/credentials"
	"oras.land/oras-go/v2/registry/remote/retry"

	"github.com/beagle-oci/beagle/internal/sigverify/sigtest"
)

func main() {
	plainHTTP := flag.Bool("plain-http", true, "use HTTP instead of HTTPS")
	prefix := flag.String("prefix", "demo", "repository namespace")
	trustedRoot := flag.String("trusted-root", "bin/demo-trusted-root.json", "where to write the trusted root of the demo signatures")
	publicKey := flag.String("public-key", "bin/demo-cosign.pub", "where to write the public key of the demo key signature")
	notationDir := flag.String("notation-config", "bin/demo-notation", "where to write the Notation trust policy and trust store of the demo")
	configPath := flag.String("config", "bin/demo-config.yaml", "where to write a beagle config with contexts for the demo")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: seed [flags] <registry>")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	sigstore, err := sigtest.New()
	if err != nil {
		log.Fatal(err)
	}
	key, err := sigtest.NewKeyPair()
	if err != nil {
		log.Fatal(err)
	}
	notation, err := sigtest.NewNotation("beagle-demo", notationSigner)
	if err != nil {
		log.Fatal(err)
	}
	s := &seeder{host: flag.Arg(0), plainHTTP: *plainHTTP, prefix: *prefix, sigstore: sigstore, key: key, notation: notation}
	if err := s.run(context.Background()); err != nil {
		log.Fatal(err)
	}
	if err := writeTrustedRoot(sigstore, *trustedRoot); err != nil {
		log.Fatal(err)
	}
	if err := writeFile(*publicKey, key.PublicPEM); err != nil {
		log.Fatal(err)
	}
	if err := s.writeNotationConfig(*notationDir); err != nil {
		log.Fatal(err)
	}
	if err := writeDemoConfig(*configPath, s, *trustedRoot, *publicKey, *notationDir); err != nil {
		log.Fatal(err)
	}
	log.Printf("wrote the demo trusted root to %s, the demo key to %s, the Notation trust policy to %s and contexts to %s, try: make run-demo",
		*trustedRoot, *publicKey, *notationDir, *configPath)
}

// Identities of the demo signatures and builds.
const (
	demoSigner             = "release@beagle.example"
	demoIssuer             = "https://accounts.beagle.example"
	demoWorkflow           = "https://github.com/beagle-oci/demo/.github/workflows/release.yml@refs/tags/v1.0.0"
	bundleType             = "application/vnd.dev.sigstore.bundle.v0.3+json"
	predicateCosignSign    = "https://sigstore.dev/cosign/sign/v1"
	predicateSLSA          = "https://slsa.dev/provenance/v1"
	predicateSLSAv02       = "https://slsa.dev/provenance/v0.2"
	predicateSPDX          = "https://spdx.dev/Document"
	predicateCycloneDX     = "https://cyclonedx.org/bom"
	predicateVuln          = "https://cosign.sigstore.dev/attestation/vuln/v1"
	mediaTypeSimpleSigning = "application/vnd.dev.cosign.simplesigning.v1+json"
)

// notationSigner is the subject of the demo Notation signing certificate.
// Notation wants C, ST and O in trusted identities.
var notationSigner = pkix.Name{CommonName: "release", Organization: []string{"beagle.example"}, Province: []string{"WA"}, Country: []string{"US"}}

type seeder struct {
	host      string
	plainHTTP bool
	prefix    string
	client    *auth.Client
	sigstore  *sigtest.Sigstore
	key       *sigtest.KeyPair
	notation  *sigtest.Notation
}

// writeNotationConfig writes a notation configuration that trusts the demo
// CA's release certificate for the app repository, like notation cert add
// and notation policy import.
func (s *seeder) writeNotationConfig(dir string) error {
	// Leftovers of an earlier seed would name an old CA.
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return sigtest.WriteNotationConfig(dir, []sigtest.TrustPolicy{{
		Name:              "demo-app",
		RegistryScopes:    []string{s.host + "/" + s.prefix + "/app"},
		Level:             "strict",
		Stores:            []string{"ca:" + s.notation.Name},
		TrustedIdentities: []string{"x509.subject: C=US, ST=WA, O=beagle.example, CN=release"},
	}}, s.notation)
}

func writeTrustedRoot(s *sigtest.Sigstore, path string) error {
	data, err := s.TrustedRootJSON()
	if err != nil {
		return err
	}
	return writeFile(path, data)
}

func writeFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// bundleAnnotations are the manifest annotations cosign v3 sets on a bundle.
func bundleAnnotations(predicateType string) map[string]string {
	return map[string]string{
		"dev.sigstore.bundle.content":       "dsse-envelope",
		"dev.sigstore.bundle.predicateType": predicateType,
	}
}

func (s *seeder) repo(name string) (*remote.Repository, error) {
	if s.client == nil {
		s.client = &auth.Client{Client: retry.DefaultClient, Cache: auth.NewCache()}
		if store, err := credentials.NewStoreFromDocker(credentials.StoreOptions{}); err == nil {
			s.client.Credential = credentials.Credential(store)
		}
	}
	r, err := remote.NewRepository(s.host + "/" + s.prefix + "/" + name)
	if err != nil {
		return nil, err
	}
	r.PlainHTTP = s.plainHTTP
	r.Client = s.client
	// Keep stale referrers tag indexes instead of deleting them, so seeding
	// works on registries without the delete API.
	r.SkipReferrersGC = true
	return r, nil
}

func (s *seeder) run(ctx context.Context) error {
	app, err := s.repo("app")
	if err != nil {
		return err
	}

	amd64, err := pushImage(ctx, app, "amd64", "v1.0.0")
	if err != nil {
		return err
	}
	arm64, err := pushImage(ctx, app, "arm64", "v1.0.0")
	if err != nil {
		return err
	}
	index, err := pushIndex(ctx, app, amd64, arm64)
	if err != nil {
		return err
	}
	for _, tag := range []string{"v1.0.0", "latest"} {
		if err := app.Tag(ctx, index, tag); err != nil {
			return err
		}
	}
	old, err := pushImage(ctx, app, "amd64", "v0.9.0")
	if err != nil {
		return err
	}
	if err := app.Tag(ctx, old, "v0.9.0"); err != nil {
		return err
	}
	log.Printf("pushed %s/%s/app:v1.0.0 (%s)", s.host, s.prefix, index.Digest)

	// docker buildx build --sbom --provenance keeps the attestations in the
	// index itself, in an attestation manifest next to the image.
	rc, err := pushImage(ctx, app, "amd64", "v1.1.0-rc.1")
	if err != nil {
		return err
	}
	rcAttestations, err := pushAttestationManifest(ctx, app, rc, "v1.1.0-rc.1")
	if err != nil {
		return err
	}
	rcIndex, err := pushIndex(ctx, app, rc, rcAttestations)
	if err != nil {
		return err
	}
	if err := app.Tag(ctx, rcIndex, "v1.1.0-rc.1"); err != nil {
		return err
	}

	sigBundle, err := s.sigstore.SignImage(index.Digest, demoSigner, demoIssuer)
	if err != nil {
		return err
	}
	sig, err := attach(ctx, app, index, bundleType, bundleAnnotations(predicateCosignSign), bundleType, string(sigBundle))
	if err != nil {
		return err
	}
	sbom, err := attach(ctx, app, index, "application/spdx+json", nil, "application/spdx+json", spdxDocument())
	if err != nil {
		return err
	}
	sbomBundle, err := s.sigstore.SignImage(sbom.Digest, demoSigner, demoIssuer)
	if err != nil {
		return err
	}
	if _, err := attach(ctx, app, sbom, bundleType, bundleAnnotations(predicateCosignSign), bundleType, string(sbomBundle)); err != nil {
		return err
	}
	provenance, err := s.sigstore.AttestPredicate(index.Digest, predicateSLSA, provenancePredicate(), demoSigner, demoIssuer)
	if err != nil {
		return err
	}
	if _, err := attach(ctx, app, index, bundleType, bundleAnnotations(predicateSLSA), bundleType, string(provenance)); err != nil {
		return err
	}
	// cosign attest --type cyclonedx: an SBOM as a signed attestation.
	cdx, err := s.sigstore.AttestPredicate(index.Digest, predicateCycloneDX, cyclonedxDocument(), demoSigner, demoIssuer)
	if err != nil {
		return err
	}
	if _, err := attach(ctx, app, index, bundleType, bundleAnnotations(predicateCycloneDX), bundleType, string(cdx)); err != nil {
		return err
	}
	// A signature from a Sigstore instance nobody trusts: invalid.
	forger, err := sigtest.New()
	if err != nil {
		return err
	}
	forged, err := forger.SignImage(old.Digest, "mallory@evil.example", demoIssuer)
	if err != nil {
		return err
	}
	if _, err := attach(ctx, app, old, bundleType, bundleAnnotations(predicateCosignSign), bundleType, string(forged)); err != nil {
		return err
	}
	// cosign attest --type vuln: a Trivy scan of the old release.
	vuln, err := s.sigstore.AttestPredicate(old.Digest, predicateVuln, vulnPredicate(), demoSigner, demoIssuer)
	if err != nil {
		return err
	}
	if _, err := attach(ctx, app, old, bundleType, bundleAnnotations(predicateVuln), bundleType, string(vuln)); err != nil {
		return err
	}
	// The vendor's answer to that scan: a CSAF VEX document.
	if _, err := attach(ctx, app, old, "application/csaf+json", nil, "application/json",
		csafVEX(app.Reference.Registry+"/"+app.Reference.Repository, old.Digest)); err != nil {
		return err
	}
	if _, err := attach(ctx, app, index, "application/vnd.openvex+json", nil, "application/vnd.openvex+json", openvexDocument()); err != nil {
		return err
	}
	// notation sign: a JWS envelope, with the certificate thumbprints
	// notation puts on the signature manifest.
	notationSig, err := s.notation.Sign(amd64)
	if err != nil {
		return err
	}
	if _, err := attach(ctx, app, amd64, "application/vnd.cncf.notary.signature",
		map[string]string{"io.cncf.notary.x509chain.thumbprint#S256": s.notation.Thumbprints()}, "application/jose+json", string(notationSig)); err != nil {
		return err
	}
	if _, err := attach(ctx, app, arm64, "application/sarif+json", nil, "application/sarif+json", sarifReport()); err != nil {
		return err
	}
	// cosign attest --type cyclonedx with a CycloneDX VEX: the answer to
	// the SARIF report.
	cdxVEX, err := s.sigstore.AttestPredicate(arm64.Digest, predicateCycloneDX, cyclonedxVEX(), demoSigner, demoIssuer)
	if err != nil {
		return err
	}
	if _, err := attach(ctx, app, arm64, bundleType, bundleAnnotations(predicateCycloneDX), bundleType, string(cdxVEX)); err != nil {
		return err
	}
	log.Printf("attached signature %s, SBOM %s and more", sig.Digest, sbom.Digest)

	// cosign < v3 stored signatures and attestations under digest tags.
	digestTag := strings.Replace(index.Digest.String(), ":", "-", 1)
	payload, annotations, err := s.sigstore.SignLegacy(index.Digest, demoSigner, demoIssuer)
	if err != nil {
		return err
	}
	if err := pushLegacyCosign(ctx, app, digestTag+".sig", mediaTypeSimpleSigning, string(payload), annotations); err != nil {
		return err
	}
	if err := pushLegacyCosign(ctx, app, digestTag+".att", "application/vnd.dsse.envelope.v1+json",
		legacyAttestation(app.Reference.Registry+"/"+app.Reference.Repository, index.Digest), nil); err != nil {
		return err
	}
	log.Printf("pushed cosign legacy tags %s.sig and .att", digestTag)

	chart, err := s.repo("chart")
	if err != nil {
		return err
	}
	var latestChart ocispec.Descriptor
	for _, c := range demoCharts {
		if latestChart, err = pushChart(ctx, chart, c); err != nil {
			return err
		}
	}
	// Charts are often signed with a key: cosign sign --key.
	chartSig, err := s.sigstore.SignImageWithKey(s.key, latestChart.Digest, true)
	if err != nil {
		return err
	}
	if _, err := attach(ctx, chart, latestChart, bundleType, bundleAnnotations(predicateCosignSign), bundleType, string(chartSig)); err != nil {
		return err
	}
	log.Printf("pushed %s/%s/chart:0.1.0 and 0.2.0 (signed with a key)", s.host, s.prefix)

	docs, err := s.repo("docs")
	if err != nil {
		return err
	}
	layer, err := pushBlob(ctx, docs, "text/markdown", []byte("# beagle\n\nSniffing around registries.\n"), "README.md")
	if err != nil {
		return err
	}
	d, err := oras.PackManifest(ctx, docs, oras.PackManifestVersion1_1, "application/vnd.example.docs.v1", oras.PackManifestOptions{Layers: []ocispec.Descriptor{layer}})
	if err != nil {
		return err
	}
	if err := docs.Tag(ctx, d, "latest"); err != nil {
		return err
	}
	// A valid signature, but not by the release identity.
	docsSig, err := s.sigstore.SignImage(d.Digest, "intern@beagle.example", demoIssuer)
	if err != nil {
		return err
	}
	if _, err := attach(ctx, docs, d, bundleType, bundleAnnotations(predicateCosignSign), bundleType, string(docsSig)); err != nil {
		return err
	}
	log.Printf("pushed %s/%s/docs:latest (signed by an unexpected identity)", s.host, s.prefix)
	return nil
}

func pushBlob(ctx context.Context, r *remote.Repository, mediaType string, data []byte, title string) (ocispec.Descriptor, error) {
	d, err := oras.PushBytes(ctx, r, mediaType, data)
	if err != nil {
		return d, err
	}
	if title != "" {
		d.Annotations = map[string]string{ocispec.AnnotationTitle: title}
	}
	return d, nil
}

// tarLayer pushes a gzipped tar with one file as an image layer.
func tarLayer(ctx context.Context, r *remote.Repository, name string, mode int64, content string) (ocispec.Descriptor, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(content)), ModTime: time.Unix(0, 0)})
	_, _ = tw.Write([]byte(content))
	_ = tw.Close()
	_ = gz.Close()
	return pushBlob(ctx, r, ocispec.MediaTypeImageLayerGzip, buf.Bytes(), "")
}

// pushImage pushes a small image: a base layer shared by all versions, the
// app, and for release candidates a preview config, so comparing versions
// shows layers and settings that stay, change and come.
func pushImage(ctx context.Context, r *remote.Repository, arch, version string) (ocispec.Descriptor, error) {
	created := time.Now().UTC()
	base, err := tarLayer(ctx, r, "etc/os-release", 0o644, "NAME=\"beagle demo base\"\nARCH="+arch+"\n")
	if err != nil {
		return base, err
	}
	app, err := tarLayer(ctx, r, "app", 0o755, "#!/bin/sh\necho hello from "+arch+" "+version+"\n")
	if err != nil {
		return app, err
	}
	layers := []ocispec.Descriptor{base, app}
	history := []ocispec.History{
		{Created: &created, CreatedBy: "ADD rootfs.tar.gz / # buildkit"},
		{Created: &created, CreatedBy: "ENV PATH=/usr/local/bin:/usr/bin:/bin", EmptyLayer: true},
		{Created: &created, CreatedBy: "COPY app /app # buildkit"},
	}
	cfg := ocispec.ImageConfig{
		User:         "65532",
		Entrypoint:   []string{"/app"},
		Env:          []string{"PATH=/usr/local/bin:/usr/bin:/bin", "APP_VERSION=" + version},
		ExposedPorts: map[string]struct{}{"8080/tcp": {}},
		Labels:       map[string]string{"org.opencontainers.image.version": version},
	}
	if strings.Contains(version, "-rc") {
		preview, err := tarLayer(ctx, r, "etc/app/preview.conf", 0o644, "features=all\n")
		if err != nil {
			return preview, err
		}
		layers = append(layers, preview)
		history = append(history, ocispec.History{Created: &created, CreatedBy: "COPY preview.conf /etc/app/ # buildkit"})
		cfg.Env = append(cfg.Env, "APP_PREVIEW=1")
		cfg.ExposedPorts["9090/tcp"] = struct{}{}
	}
	if strings.HasPrefix(version, "v0.") {
		// The old release ran as root.
		cfg.User = ""
	}
	cfgJSON, _ := json.Marshal(ocispec.Image{
		Created:  &created,
		Platform: ocispec.Platform{OS: "linux", Architecture: arch},
		Config:   cfg,
		RootFS:   ocispec.RootFS{Type: "layers"},
		History:  history,
	})
	config, err := pushBlob(ctx, r, ocispec.MediaTypeImageConfig, cfgJSON, "")
	if err != nil {
		return config, err
	}
	d, err := oras.PackManifest(ctx, r, oras.PackManifestVersion1_1, "", oras.PackManifestOptions{
		ConfigDescriptor: &config,
		Layers:           layers,
		ManifestAnnotations: map[string]string{
			ocispec.AnnotationCreated: created.Format(time.RFC3339),
			ocispec.AnnotationVersion: version,
			ocispec.AnnotationSource:  "https://github.com/example/app",
		},
	})
	if err != nil {
		return d, err
	}
	d.Platform = &ocispec.Platform{OS: "linux", Architecture: arch}
	return d, nil
}

func pushIndex(ctx context.Context, r *remote.Repository, manifests ...ocispec.Descriptor) (ocispec.Descriptor, error) {
	idx := ocispec.Index{
		MediaType:   ocispec.MediaTypeImageIndex,
		Manifests:   manifests,
		Annotations: map[string]string{ocispec.AnnotationCreated: time.Now().UTC().Format(time.RFC3339)},
	}
	idx.SchemaVersion = 2
	data, err := json.Marshal(idx)
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	return oras.PushBytes(ctx, r, ocispec.MediaTypeImageIndex, data)
}

// pushAttestationManifest pushes what BuildKit adds to an index for image:
// an SPDX SBOM and SLSA v0.2 provenance as in-toto statement layers.
func pushAttestationManifest(ctx context.Context, r *remote.Repository, image ocispec.Descriptor, version string) (ocispec.Descriptor, error) {
	name := r.Reference.Registry + "/" + r.Reference.Repository
	statements := []struct {
		predicateType string
		predicate     json.RawMessage
	}{
		{predicateSPDX, json.RawMessage(spdxDocument())},
		{predicateSLSAv02, buildkitProvenance(version)},
	}
	var layers []ocispec.Descriptor
	var diffIDs []digest.Digest
	for _, st := range statements {
		l, err := pushBlob(ctx, r, "application/vnd.in-toto+json", statement(name, image.Digest, st.predicateType, st.predicate), "")
		if err != nil {
			return l, err
		}
		l.Annotations = map[string]string{"in-toto.io/predicate-type": st.predicateType}
		layers = append(layers, l)
		diffIDs = append(diffIDs, l.Digest)
	}
	cfg, err := json.Marshal(ocispec.Image{
		Platform: ocispec.Platform{OS: "unknown", Architecture: "unknown"},
		RootFS:   ocispec.RootFS{Type: "layers", DiffIDs: diffIDs},
	})
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	config, err := pushBlob(ctx, r, ocispec.MediaTypeImageConfig, cfg, "")
	if err != nil {
		return config, err
	}
	d, err := oras.PackManifest(ctx, r, oras.PackManifestVersion1_1, "", oras.PackManifestOptions{ConfigDescriptor: &config, Layers: layers})
	if err != nil {
		return d, err
	}
	d.Platform = &ocispec.Platform{OS: "unknown", Architecture: "unknown"}
	d.Annotations = map[string]string{
		"vnd.docker.reference.type":   "attestation-manifest",
		"vnd.docker.reference.digest": image.Digest.String(),
	}
	return d, nil
}

// attach pushes an OCI 1.1 artifact that refers to subject. oras-go
// maintains the referrers tag schema if the registry lacks the referrers API.
func attach(ctx context.Context, r *remote.Repository, subject ocispec.Descriptor, artifactType string, annotations map[string]string, layerType, content string) (ocispec.Descriptor, error) {
	layer, err := pushBlob(ctx, r, layerType, []byte(content), "")
	if err != nil {
		return layer, err
	}
	subj := ocispec.Descriptor{MediaType: subject.MediaType, Digest: subject.Digest, Size: subject.Size}
	return oras.PackManifest(ctx, r, oras.PackManifestVersion1_1, artifactType, oras.PackManifestOptions{
		Subject:             &subj,
		Layers:              []ocispec.Descriptor{layer},
		ManifestAnnotations: annotations,
	})
}

func pushLegacyCosign(ctx context.Context, r *remote.Repository, tag, layerType, payload string, annotations map[string]string) error {
	layer, err := pushBlob(ctx, r, layerType, []byte(payload), "")
	if err != nil {
		return err
	}
	layer.Annotations = annotations
	config, err := pushBlob(ctx, r, ocispec.MediaTypeImageConfig, []byte(`{"architecture":"","os":"","rootfs":{"type":"layers","diff_ids":[]}}`), "")
	if err != nil {
		return err
	}
	d, err := oras.PackManifest(ctx, r, oras.PackManifestVersion1_1, "", oras.PackManifestOptions{
		ConfigDescriptor: &config,
		Layers:           []ocispec.Descriptor{layer},
	})
	if err != nil {
		return err
	}
	return r.Tag(ctx, d, tag)
}

// pushChart pushes a chart like helm push: Chart.yaml as JSON config and
// the packaged chart as the only layer.
func pushChart(ctx context.Context, r *remote.Repository, c demoChart) (ocispec.Descriptor, error) {
	config, err := pushBlob(ctx, r, "application/vnd.cncf.helm.config.v1+json", c.config(), "")
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	archive, err := c.archive()
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	layer, err := pushBlob(ctx, r, "application/vnd.cncf.helm.chart.content.v1.tar+gzip", archive, chartName(c))
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	d, err := oras.PackManifest(ctx, r, oras.PackManifestVersion1_1, "", oras.PackManifestOptions{
		ConfigDescriptor: &config,
		Layers:           []ocispec.Descriptor{layer},
	})
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	return d, r.Tag(ctx, d, c.version)
}
