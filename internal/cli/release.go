package cli

// The release builder sets releaseVersion at link time.
//
//nolint:gochecknoglobals // The linker's -X flag requires a package-level string variable.
var releaseVersion string
