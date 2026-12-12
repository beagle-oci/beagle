package ocitest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"time"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// File is an entry of a layer built by Layer. A Name ending in "/" is a
// directory; Link makes a symlink, or a hard link if Hard is set.
type File struct {
	Name string
	Body string
	Link string
	Hard bool
	Mode int64
	// Type overrides the tar type flag, e.g. tar.TypeChar.
	Type byte
}

// Layer builds a layer blob: a tar archive of files, gzip-compressed if gz
// is set.
func Layer(gz bool, files ...File) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range files {
		h := &tar.Header{Name: f.Name, Mode: f.Mode, ModTime: Created, Typeflag: tar.TypeReg, Size: int64(len(f.Body))}
		switch {
		case f.Type != 0:
			h.Typeflag, h.Size = f.Type, 0
		case len(f.Name) > 0 && f.Name[len(f.Name)-1] == '/':
			h.Typeflag, h.Size = tar.TypeDir, 0
		case f.Link != "" && f.Hard:
			h.Typeflag, h.Linkname, h.Size = tar.TypeLink, f.Link, 0
		case f.Link != "":
			h.Typeflag, h.Linkname, h.Size = tar.TypeSymlink, f.Link, 0
		}
		if h.Mode == 0 {
			h.Mode = 0o644
			if h.Typeflag == tar.TypeDir {
				h.Mode = 0o755
			}
		}
		if err := tw.WriteHeader(h); err != nil {
			panic(err)
		}
		if h.Size > 0 {
			if _, err := tw.Write([]byte(f.Body)); err != nil {
				panic(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		panic(err)
	}
	if !gz {
		return buf.Bytes()
	}
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	zw.ModTime = time.Time{}
	if _, err := zw.Write(buf.Bytes()); err != nil {
		panic(err)
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	return out.Bytes()
}

// PushImage pushes a linux/amd64 image with the given layer blobs, gzip
// layers if they start with the gzip magic, and tags it.
func PushImage(r *Registry, repo, tag string, layers ...[]byte) ocispec.Descriptor {
	created := Created
	cfg, _ := json.Marshal(ocispec.Image{
		Created:  &created,
		Platform: ocispec.Platform{OS: "linux", Architecture: "amd64"},
		RootFS:   ocispec.RootFS{Type: "layers"},
	})
	m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, Config: r.PushBlob(repo, ocispec.MediaTypeImageConfig, cfg)}
	m.SchemaVersion = 2
	for _, l := range layers {
		mt := ocispec.MediaTypeImageLayer
		if bytes.HasPrefix(l, []byte{0x1f, 0x8b}) {
			mt = ocispec.MediaTypeImageLayerGzip
		}
		m.Layers = append(m.Layers, r.PushBlob(repo, mt, l))
	}
	return r.PushManifest(repo, tag, ocispec.MediaTypeImageManifest, m)
}
