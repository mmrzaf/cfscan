package fakecf

import (
	"io"
	"log"
)

// discardLogger silences the TLS handshake noise that failed probes cause.
func discardLogger() *log.Logger { return log.New(io.Discard, "", 0) }
