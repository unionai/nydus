// Copyright 2022 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

package converter

import (
	"strings"

	"github.com/goharbor/acceleration-service/pkg/remote"
)

func hosts(opt Opt) remote.HostFunc {
	maps := map[string]bool{
		opt.Source:       opt.SourceInsecure,
		opt.Target:       opt.TargetInsecure,
		opt.ChunkDictRef: opt.ChunkDictInsecure,
		opt.CacheRef:     opt.CacheInsecure,
	}
	// A ref that isn't one of the above, such as the tag that the referrers fallback pushes next
	// to the target, takes the setting of a configured ref on the same registry, the target's
	// first.
	authorities := map[string]bool{}
	for _, r := range []struct {
		ref      string
		insecure bool
	}{
		{opt.Target, opt.TargetInsecure},
		{opt.Source, opt.SourceInsecure},
		{opt.ChunkDictRef, opt.ChunkDictInsecure},
		{opt.CacheRef, opt.CacheInsecure},
	} {
		if _, ok := authorities[authority(r.ref)]; !ok {
			authorities[authority(r.ref)] = r.insecure
		}
	}
	return func(ref string) (remote.CredentialFunc, bool, error) {
		insecure, ok := maps[ref]
		if !ok {
			insecure = authorities[authority(ref)]
		}
		return remote.NewDockerConfigCredFunc(), insecure, nil
	}
}

func authority(ref string) string {
	i := strings.Index(ref, "/")
	if i > 0 {
		return ref[:i]
	} else {
		return ref
	}
}
