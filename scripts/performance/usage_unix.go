//go:build performanceprobe && (darwin || linux)

package main

import (
	"runtime"
	"syscall"
	"time"
)

func processUsage() (self, children *usage) {
	return usageFor(syscall.RUSAGE_SELF), usageFor(syscall.RUSAGE_CHILDREN)
}

func usageFor(who int) *usage {
	var data syscall.Rusage
	if err := syscall.Getrusage(who, &data); err != nil {
		return nil
	}

	if data.Maxrss < 0 {
		return nil
	}

	rss := uint64(data.Maxrss)
	// Normalize Linux's kibibytes to bytes, the unit Darwin already uses.
	if runtime.GOOS == "linux" {
		const bytesPerKiB = 1 << 10

		rss *= bytesPerKiB
	}

	return &usage{cpu: time.Duration(data.Utime.Nano() + data.Stime.Nano()), rss: rss}
}
