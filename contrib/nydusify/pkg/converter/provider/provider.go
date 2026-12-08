// Copyright 2022 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/containerd/containerd/archive/compression"
	"github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/images/archive"
	"github.com/containerd/containerd/v2/core/remotes"
	"github.com/containerd/containerd/v2/core/remotes/docker"
	"github.com/containerd/errdefs"
	"github.com/containerd/platforms"
	"github.com/distribution/reference"
	nydusifyutils "github.com/dragonflyoss/nydus/contrib/nydusify/pkg/utils"
	"github.com/goharbor/acceleration-service/pkg/cache"
	accelcontent "github.com/goharbor/acceleration-service/pkg/content"
	"github.com/goharbor/acceleration-service/pkg/remote"
	"github.com/goharbor/acceleration-service/pkg/utils"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/pkg/errors"
	"github.com/sirupsen/logrus"
)

var LayerConcurrentLimit = 5

type Provider struct {
	mutex          sync.Mutex
	usePlainHTTP   bool
	images         map[string]*ocispec.Descriptor
	store          content.Store
	hosts          remote.HostFunc
	platformMC     platforms.MatchComparer
	cacheSize      int
	cacheVersion   string
	chunkSize      int64
	pushRetryCount int
	pushRetryDelay time.Duration
	localSource    string
	localTarget    string
}

// New creates a Provider with optional custom content.Store override.
// If storeOverride is nil, defaults to using accelcontent.NewContent.
func New(root string, hosts remote.HostFunc, cacheSize uint, cacheVersion string, platformMC platforms.MatchComparer, chunkSize int64, storeOverride content.Store) (*Provider, error) {
	contentDir := filepath.Join(root, "content")
	if err := os.MkdirAll(contentDir, 0755); err != nil {
		return nil, err
	}

	var store content.Store
	var err error
	if storeOverride != nil {
		store = storeOverride
	} else {
		store, err = accelcontent.NewContent(hosts, contentDir, root, "0MB")
		if err != nil {
			return nil, err
		}
	}

	return &Provider{
		images:         make(map[string]*ocispec.Descriptor),
		store:          store,
		hosts:          hosts,
		cacheSize:      int(cacheSize),
		platformMC:     platformMC,
		cacheVersion:   cacheVersion,
		chunkSize:      chunkSize,
		pushRetryCount: 3,
		pushRetryDelay: 5 * time.Second,
	}, nil
}

func newDefaultClient(skipTLSVerify bool) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   30 * time.Second,
				KeepAlive: 30 * time.Second,
				DualStack: true,
			}).DialContext,
			MaxIdleConns:          10,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 5 * time.Second,
			DisableKeepAlives:     true,
			TLSNextProto:          make(map[string]func(authority string, c *tls.Conn) http.RoundTripper),
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: skipTLSVerify,
			},
		},
	}
}

func newResolver(insecure, plainHTTP bool, credFunc remote.CredentialFunc, chunkSize int64, tracker docker.StatusTracker) remotes.Resolver {
	registryHosts := docker.ConfigureDefaultRegistries(
		docker.WithAuthorizer(
			docker.NewDockerAuthorizer(
				docker.WithAuthClient(newDefaultClient(insecure)),
				docker.WithAuthCreds(credFunc),
			),
		),
		docker.WithClient(newDefaultClient(insecure)),
		docker.WithPlainHTTP(func(_ string) (bool, error) {
			return plainHTTP, nil
		}),
		docker.WithChunkSize(chunkSize),
	)

	return docker.NewResolver(docker.ResolverOptions{
		Hosts:   registryHosts,
		Tracker: tracker,
	})
}

func (pvd *Provider) UsePlainHTTP() {
	pvd.usePlainHTTP = true
}

func (pvd *Provider) Resolver(ref string) (remotes.Resolver, error) {
	return pvd.resolverWithTracker(ref, docker.NewInMemoryTracker())
}

// resolverWithTracker returns a resolver for ref that records push status in tracker. The
// tracker keys status by descriptor only, not by repository, so a tracker shared between pushes
// to different repositories would skip the second push's uploads.
func (pvd *Provider) resolverWithTracker(ref string, tracker docker.StatusTracker) (remotes.Resolver, error) {
	credFunc, insecure, err := pvd.hosts(ref)
	if err != nil {
		return nil, err
	}
	return newResolver(insecure, pvd.usePlainHTTP, credFunc, pvd.chunkSize, tracker), nil
}

// Implements the acceleration service Provider Pull
// Will pull image from remote registry or import from local tar file based on configuration
func (pvd *Provider) Pull(ctx context.Context, ref string) error {
	var (
		img images.Image
		err error
	)
	if pvd.localSource != "" {
		logrus.Infof("importing source image from %s", pvd.localSource)
		if img, err = pvd.localPull(ctx, pvd.localSource); err != nil {
			return err
		}
	} else {
		logrus.Infof("pulling source image from %s", ref)
		if img, err = pvd.remotePull(ctx, ref); err != nil {
			return err
		}
	}

	pvd.mutex.Lock()
	defer pvd.mutex.Unlock()
	pvd.images[ref] = &img.Target

	return nil
}

func (pvd *Provider) localPull(ctx context.Context, path string) (images.Image, error) {
	f, err := os.Open(path)
	if err != nil {
		return images.Image{}, err
	}
	defer f.Close()

	ds, err := compression.DecompressStream(f)
	if err != nil {
		return images.Image{}, err
	}
	defer ds.Close()

	img, err := pvd.Import(ctx, ds)
	return img, err
}

func (pvd *Provider) remotePull(ctx context.Context, ref string) (images.Image, error) {
	resolver, err := pvd.Resolver(ref)
	if err != nil {
		return images.Image{}, err
	}
	rc := &client.RemoteContext{
		Resolver:               resolver,
		PlatformMatcher:        pvd.platformMC,
		MaxConcurrentDownloads: LayerConcurrentLimit,
	}

	img, err := fetch(ctx, pvd.store, rc, ref, 0)
	return img, err
}

// SetPushRetryConfig sets the retry configuration for push operations
func (pvd *Provider) SetPushRetryConfig(count int, delay time.Duration) {
	pvd.mutex.Lock()
	defer pvd.mutex.Unlock()
	pvd.pushRetryCount = count
	pvd.pushRetryDelay = delay
}

// Implements the acceleration service Provider Push
// Will push image to remote registry or export to local tar file based on configuration
func (pvd *Provider) Push(ctx context.Context, desc ocispec.Descriptor, ref string) error {
	if pvd.localTarget != "" {
		logrus.Infof("exporting target image to %s", pvd.localTarget)
		return pvd.localPush(ctx, desc, ref, pvd.localTarget)
	}

	logrus.Infof("pushing target image to %s", ref)
	tracker, err := pvd.remotePush(ctx, desc, ref)
	if err != nil {
		return err
	}

	// If Subject was set in the manifest, check that it was accepted by the registry.
	// Otherwise, fall back to tag based
	status, err := tracker.GetStatus(remotes.MakeRefKey(ctx, desc))
	if err != nil {
		return err
	}

	if status.SubjectDigest == "" {
		manifest, err := readManifest(ctx, pvd.ContentStore(), desc)
		if err != nil {
			return err
		}
		if manifest.Subject != nil {
			logrus.Infof("registry does not support referrers, falling back to tag based for %s", ref)
			return pvd.pushReferrersIndex(ctx, desc, ref, *manifest.Subject)
		}
	}

	return nil
}

func (pvd *Provider) pushReferrersIndex(ctx context.Context, referrerDesc ocispec.Descriptor, referrerRef string, subjDesc ocispec.Descriptor) error {
	index := ocispec.Index{
		Versioned: specs.Versioned{
			SchemaVersion: 2,
		},
		MediaType:    ocispec.MediaTypeImageIndex,
		ArtifactType: "",
		Manifests:    []ocispec.Descriptor{referrerDesc},
	}

	desc := &ocispec.Descriptor{
		MediaType: index.MediaType,
	}

	ref, err := referrersTagRef(referrerRef, subjDesc)
	if err != nil {
		return err
	}

	desc, err = utils.WriteJSON(ctx, pvd.ContentStore(), &index, *desc, ref, nil)
	if err != nil {
		return err
	}

	_, err = pvd.remotePush(ctx, *desc, ref)
	return err
}

// referrersTagRef names the referrers fallback index for a subject: the referrer's repository,
// with any tag or digest dropped, tagged with the subject digest as <alg>-<hex>. Splitting the
// reference at its last colon instead would cut at a registry port or inside a digest.
func referrersTagRef(referrerRef string, subjDesc ocispec.Descriptor) (string, error) {
	named, err := reference.ParseDockerRef(referrerRef)
	if err != nil {
		return "", errors.Wrapf(err, "parse referrer reference %s", referrerRef)
	}
	tag := strings.ReplaceAll(subjDesc.Digest.String(), ":", "-")
	tagged, err := reference.WithTag(reference.TrimNamed(named), tag)
	if err != nil {
		return "", errors.Wrapf(err, "tag %s with %s", referrerRef, tag)
	}
	return tagged.String(), nil
}

func readManifest(ctx context.Context, cs content.Store, desc ocispec.Descriptor) (ocispec.Manifest, error) {
	var manifest ocispec.Manifest
	_, err := utils.ReadJSON(ctx, cs, &manifest, desc)
	if err != nil {
		return ocispec.Manifest{}, err
	}

	return manifest, nil
}

func (pvd *Provider) localPush(ctx context.Context, desc ocispec.Descriptor, ref string, path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := pvd.Export(ctx, f, &desc, ref); err != nil {
		return errors.Wrap(err, "export target image to target tar file")
	}
	return nil
}

// remotePush pushes desc to ref, and returns the status tracker of the push, which only this
// push uses.
func (pvd *Provider) remotePush(ctx context.Context, desc ocispec.Descriptor, ref string) (docker.StatusTracker, error) {
	tracker := docker.NewInMemoryTracker()
	resolver, err := pvd.resolverWithTracker(ref, tracker)
	if err != nil {
		return nil, err
	}
	rc := &client.RemoteContext{
		Resolver:                    resolver,
		PlatformMatcher:             pvd.platformMC,
		MaxConcurrentUploadedLayers: LayerConcurrentLimit,
	}

	err = nydusifyutils.WithRetry(func() error {
		return push(ctx, pvd.store, rc, desc, ref)
	}, pvd.pushRetryCount, pvd.pushRetryDelay)

	if err != nil {
		logrus.WithError(err).Error("Push failed after all attempts")
	}
	return tracker, err
}

func (pvd *Provider) Import(ctx context.Context, reader io.Reader) (images.Image, error) {
	iopts := importOpts{
		dgstRefT: func(dgst digest.Digest) string {
			return "nydus" + "@" + dgst.String()
		},
		skipDgstRef:     func(name string) bool { return name != "" },
		platformMatcher: pvd.platformMC,
	}
	imgs, err := load(ctx, reader, pvd.store, iopts)
	if err != nil {
		return images.Image{}, err
	}

	if len(imgs) != 1 {
		return images.Image{}, errors.New("incorrect tarball format")
	}
	image := imgs[0]

	pvd.mutex.Lock()
	defer pvd.mutex.Unlock()
	pvd.images[image.Name] = &image.Target

	return image, nil
}

func (pvd *Provider) Export(ctx context.Context, writer io.Writer, img *ocispec.Descriptor, name string) error {
	opts := []archive.ExportOpt{archive.WithManifest(*img, name), archive.WithPlatform(pvd.platformMC)}
	return archive.Export(ctx, pvd.store, writer, opts...)
}

func (pvd *Provider) Image(_ context.Context, ref string) (*ocispec.Descriptor, error) {
	pvd.mutex.Lock()
	defer pvd.mutex.Unlock()
	if desc, ok := pvd.images[ref]; ok {
		return desc, nil
	}
	return nil, errdefs.ErrNotFound
}

func (pvd *Provider) ContentStore() content.Store {
	return pvd.store
}

func (pvd *Provider) SetContentStore(store content.Store) {
	pvd.store = store
}

func (pvd *Provider) NewRemoteCache(ctx context.Context, ref string) (context.Context, *cache.RemoteCache) {
	if ref != "" {
		return cache.New(ctx, ref, "", pvd.cacheSize, pvd)
	}
	return ctx, nil
}

func (pvd *Provider) WithLocalSource(path string) {
	pvd.localSource = path
}

func (pvd *Provider) WithLocalTarget(path string) {
	pvd.localTarget = path
}
