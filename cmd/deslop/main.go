// Command deslop analyzes the architecture of Go projects.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/skarm/deslop-please/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	status := cli.RunWithInput(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)

	stop()
	os.Exit(status)
}
