//go:build !windows || !amd64

package mempatch

import (
	"context"
	"time"
)

// Options configures pure-memory probing and patching.
type Options struct {
	Duration   time.Duration
	ProbeOnly  bool
	NoMinos    bool
	AutoLaunch bool
	ClientExe  string
	Logf       func(string, ...any)
}

// Supported reports whether the current platform/arch supports pure-memory patching.
func Supported() bool { return false }

// Probe verifies target processes and patch bytes without mutating memory.
func Probe(Options) error { return ErrUnsupportedPlatform }

// Run applies pure-memory stealth patches until ctx is canceled or Duration expires.
func Run(context.Context, Options) error { return ErrUnsupportedPlatform }
