//go:build !unix

package inputfile

import "os"

const readFlags = os.O_RDONLY
