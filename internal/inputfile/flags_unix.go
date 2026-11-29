//go:build unix

package inputfile

import (
	"os"
	"syscall"
)

// Opening a regular file in nonblocking mode leaves its read semantics intact.
// The flag lets us reach the type check if the selection became a FIFO.
const readFlags = os.O_RDONLY | syscall.O_NONBLOCK
