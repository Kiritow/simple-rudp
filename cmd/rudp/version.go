package main

import (
	"fmt"
	"runtime"
	"runtime/debug"
)

// version is set at link time by build.sh and the release workflow:
//
//	go build -ldflags '-X main.version=v1.2.3' ./cmd/rudp
//
// When it is empty, versionString falls back to the version that go build
// derives from git, such as v0.0.0-20261207120000-931d1eb2a3f4+dirty.
var version string

func versionString() string {
	v := version
	if v == "" {
		v = "(devel)"
		if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
			v = info.Main.Version
		}
	}
	return fmt.Sprintf("rudp %s (%s, %s/%s)", v, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}
