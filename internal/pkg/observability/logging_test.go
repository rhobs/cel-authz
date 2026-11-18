package observability

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestLoggerMinimumLevel(t *testing.T) {
	levels := []slog.Level{slog.LevelDebug, slog.LevelInfo, slog.LevelWarn, slog.LevelError}
	for _, minimum := range levels {
		t.Run(minimum.String(), func(t *testing.T) {
			var output bytes.Buffer
			logger := NewLogger(&output, minimum)
			for _, level := range levels {
				logger.Log(t.Context(), level, "test log", "configured_level", minimum.String())
			}
			for _, level := range levels {
				if got, want := strings.Contains(output.String(), "level="+level.String()+" "), level >= minimum; got != want {
					t.Errorf("logged %s = %t, want %t", level, got, want)
				}
			}
		})
	}
}
