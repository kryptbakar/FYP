//go:build !linux

package main

import (
	"context"
	"errors"
	"log/slog"
)

func startAudit(context.Context, *auditAssembler, auditOptions, func(), *slog.Logger) (*auditSource, error) {
	return nil, errors.New("kernel audit needs Linux")
}
