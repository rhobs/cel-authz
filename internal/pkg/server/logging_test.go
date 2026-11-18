package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"testing"
)

func TestServerLifecycleLogging(t *testing.T) {
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	_, traceConfig := startTraceCollector(t)
	server := startIntegrationServer(t, traceConfig)
	for _, path := range []string{"/readyz", "/livez", "/metrics"} {
		if status, _ := getHTTP(t, server.httpClient, server.adminURL+path); status != http.StatusOK {
			t.Errorf("%s status = %d", path, status)
		}
	}
	if err := server.stop(t); err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(&output)
	for _, want := range []string{"authz server listening", "stopping authz server", "authz server stopped"} {
		var record map[string]any
		if err := decoder.Decode(&record); err != nil {
			t.Fatalf("decode lifecycle log: %v", err)
		}
		if record["level"] != "INFO" || record["msg"] != want {
			t.Errorf("lifecycle log = %v, want INFO %q", record, want)
		}
	}
	var extra map[string]any
	if err := decoder.Decode(&extra); err != io.EOF {
		t.Error("unexpected log for a probe or metrics request")
	}
}
