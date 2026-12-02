package cmd

import (
	"bytes"
	"runtime/debug"
	"testing"
)

func TestResolveVersion(t *testing.T) {
	buildInfo := func(mainVersion string) func() (*debug.BuildInfo, bool) {
		return func() (*debug.BuildInfo, bool) {
			return &debug.BuildInfo{Main: debug.Module{Path: "github.com/chrrust/mtg", Version: mainVersion}}, true
		}
	}
	noBuildInfo := func() (*debug.BuildInfo, bool) { return nil, false }

	tests := []struct {
		name          string
		version       string
		readBuildInfo func() (*debug.BuildInfo, bool)
		want          string
	}{
		{name: "set with ldflags", version: "v1.2.3", readBuildInfo: buildInfo("v9.9.9"), want: "v1.2.3"},
		{name: "go install of a tag", version: "dev", readBuildInfo: buildInfo("v1.0.0"), want: "v1.0.0"},
		{name: "go install of a pseudo-version", version: "dev", readBuildInfo: buildInfo("v0.0.0-20260101120000-abcdef123456"), want: "v0.0.0-20260101120000-abcdef123456"},
		{name: "local build", version: "dev", readBuildInfo: buildInfo("(devel)"), want: "dev"},
		{name: "empty module version", version: "dev", readBuildInfo: buildInfo(""), want: "dev"},
		{name: "no build info", version: "dev", readBuildInfo: noBuildInfo, want: "dev"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveVersion(tc.version, tc.readBuildInfo); got != tc.want {
				t.Errorf("resolveVersion(%q) = %q, want %q", tc.version, got, tc.want)
			}
		})
	}
}

func TestVersionFlag(t *testing.T) {
	var outBuf bytes.Buffer
	origVersion := rootCmd.Version
	if origVersion == "" {
		t.Fatal("rootCmd.Version is empty, so Cobra adds no --version flag")
	}
	rootCmd.Version = "v1.2.3"
	rootCmd.SetOut(&outBuf)
	rootCmd.SetArgs([]string{"--version"})
	t.Cleanup(func() {
		rootCmd.Version = origVersion
		rootCmd.SetOut(nil)
		rootCmd.SetArgs(nil)
		// Cobra keeps flag values between runs, so turn --version off again.
		if f := rootCmd.Flags().Lookup("version"); f != nil {
			f.Value.Set(f.DefValue)
			f.Changed = false
		}
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("mtg --version: %v", err)
	}
	if got, want := outBuf.String(), "mtg version v1.2.3\n"; got != want {
		t.Errorf("mtg --version printed %q, want %q", got, want)
	}
}
