//go:build performanceprobe && !darwin && !linux

package main

func processUsage() (self, children *usage) { return nil, nil }
