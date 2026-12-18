//go:build !linux

package main

import (
	"context"
	"errors"
	"time"
)

// The process-event connector is Linux-only; elsewhere procmon falls back to polling (a no-op
// without procfs).
func startProcConnector(context.Context, func(int, time.Time), func()) error {
	return errors.New("process-event connector needs Linux")
}
