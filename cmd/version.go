package cmd

import "runtime/debug"

// version is the version 'mtg --version' prints. Release builds set it with
//
//	-ldflags "-X github.com/chrrust/mtg/cmd.version=v1.0.0"
var version = "dev"

func init() {
	rootCmd.Version = resolveVersion(version, debug.ReadBuildInfo)
}

// resolveVersion returns v, unless v is still "dev". Then it returns the
// main module's version from the build info when there is one, so a binary
// built with 'go install github.com/chrrust/mtg@v1.0.0' reports v1.0.0.
func resolveVersion(v string, readBuildInfo func() (*debug.BuildInfo, bool)) string {
	if v != "dev" {
		return v
	}
	info, ok := readBuildInfo()
	if !ok || info == nil {
		return v
	}
	if mv := info.Main.Version; mv != "" && mv != "(devel)" {
		return mv
	}
	return v
}
