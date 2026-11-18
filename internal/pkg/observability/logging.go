package observability

import (
	"io"
	"log/slog"
)

// NewLogger writes structured text logs at the configured minimum level.
func NewLogger(output io.Writer, level slog.Level) *slog.Logger {
	return slog.New(slog.NewTextHandler(output, &slog.HandlerOptions{Level: level}))
}
