package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	ctrcontent "github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/platforms"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"
)

// fakeRegistry accepts pushes and records which blobs each repository received.
type fakeRegistry struct {
	mu    sync.Mutex
	blobs map[string]map[string]bool // repository -> digests
}

func (r *fakeRegistry) has(repo, dgst string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.blobs[repo][dgst]
}

func (r *fakeRegistry) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	path := strings.TrimPrefix(req.URL.Path, "/v2/")
	if req.URL.Path == "/v2/" {
		w.WriteHeader(http.StatusOK)
		return
	}
	switch {
	case strings.Contains(path, "/blobs/uploads/"):
		repo := path[:strings.Index(path, "/blobs/uploads/")]
		switch req.Method {
		case http.MethodPost:
			w.Header().Set("Location", "/v2/"+repo+"/blobs/uploads/session")
			w.WriteHeader(http.StatusAccepted)
		case http.MethodPatch:
			_, _ = io.Copy(io.Discard, req.Body)
			w.Header().Set("Location", "/v2/"+repo+"/blobs/uploads/session")
			w.WriteHeader(http.StatusAccepted)
		case http.MethodPut:
			_, _ = io.Copy(io.Discard, req.Body)
			dgst := req.URL.Query().Get("digest")
			r.mu.Lock()
			if r.blobs[repo] == nil {
				r.blobs[repo] = map[string]bool{}
			}
			r.blobs[repo][dgst] = true
			r.mu.Unlock()
			w.Header().Set("Docker-Content-Digest", dgst)
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	case strings.Contains(path, "/blobs/"):
		repo := path[:strings.Index(path, "/blobs/")]
		dgst := path[strings.Index(path, "/blobs/")+len("/blobs/"):]
		if r.has(repo, dgst) {
			w.Header().Set("Docker-Content-Digest", dgst)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	case strings.Contains(path, "/manifests/"):
		if req.Method == http.MethodPut {
			body, _ := io.ReadAll(req.Body)
			w.Header().Set("Docker-Content-Digest", digest.FromBytes(body).String())
			w.WriteHeader(http.StatusCreated)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func writeBlob(ctx context.Context, t *testing.T, pvd *Provider, mediaType string, data []byte) ocispec.Descriptor {
	desc := ocispec.Descriptor{MediaType: mediaType, Digest: digest.FromBytes(data), Size: int64(len(data))}
	require.NoError(t, ctrcontent.WriteBlob(ctx, pvd.ContentStore(), desc.Digest.String(), bytes.NewReader(data), desc))
	return desc
}

// One Provider pushing the same image to two repositories, as a build cache push followed by the
// target push does, must upload the layers to both.
func TestPushToTwoRepositoriesUploadsToBoth(t *testing.T) {
	registry := &fakeRegistry{blobs: map[string]map[string]bool{}}
	server := httptest.NewServer(registry)
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")

	ctx := namespaces.WithNamespace(context.Background(), "nydusify")
	pvd, err := New(t.TempDir(), testHostFunc, 4, "v1", platforms.All, 0, nil)
	require.NoError(t, err)
	pvd.UsePlainHTTP()
	pvd.SetPushRetryConfig(1, time.Millisecond)

	layer := writeBlob(ctx, t, pvd, ocispec.MediaTypeImageLayerGzip, []byte("fake-layer"))
	config := writeBlob(ctx, t, pvd, ocispec.MediaTypeImageConfig, []byte(`{"architecture":"amd64","os":"linux"}`))
	manifest, err := json.Marshal(ocispec.Manifest{
		Versioned: specs.Versioned{SchemaVersion: 2},
		MediaType: ocispec.MediaTypeImageManifest,
		Config:    config,
		Layers:    []ocispec.Descriptor{layer},
	})
	require.NoError(t, err)
	manifestDesc := writeBlob(ctx, t, pvd, ocispec.MediaTypeImageManifest, manifest)

	for _, repo := range []string{"cache", "target"} {
		require.NoError(t, pvd.Push(ctx, manifestDesc, fmt.Sprintf("%s/%s:latest", host, repo)))
		require.True(t, registry.has(repo, layer.Digest.String()), "layer not uploaded to %s", repo)
		require.True(t, registry.has(repo, config.Digest.String()), "config not uploaded to %s", repo)
	}
}
