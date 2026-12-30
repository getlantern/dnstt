package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
)

// TestInitOTelHeadersFromEnvironment verifies that both exporters send the
// headers from OTEL_EXPORTER_OTLP_HEADERS and that the exported resource does
// not carry the process command line.
func TestInitOTelHeadersFromEnvironment(t *testing.T) {
	type export struct {
		header string
		body   string
	}
	var mu sync.Mutex
	exports := map[string]export{}
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		exports[r.URL.Path] = export{header: r.Header.Get("X-Ingest-Key"), body: string(body)}
		mu.Unlock()
	}))
	defer collector.Close()

	for _, k := range []string{
		"OTEL_EXPORTER_OTLP_TRACES_HEADERS", "OTEL_EXPORTER_OTLP_METRICS_HEADERS",
		"OTEL_EXPORTER_OTLP_COMPRESSION", "OTEL_EXPORTER_OTLP_TRACES_COMPRESSION",
		"OTEL_EXPORTER_OTLP_METRICS_COMPRESSION", "OTEL_RESOURCE_ATTRIBUTES",
		"OTEL_EXPORTER_OTLP_CERTIFICATE", "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_CLIENT_KEY", "OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_TRACES_CLIENT_CERTIFICATE", "OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY",
		"OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE", "OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_METRICS_CLIENT_KEY",
	} {
		t.Setenv(k, "")
		require.NoError(t, os.Unsetenv(k))
	}
	t.Setenv("OTEL_TRACES_SAMPLER", "always_on")
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "x-ingest-key=from-env")
	exe, err := os.Executable()
	require.NoError(t, err)
	ctx := context.Background()
	shutdown, err := initOTel(ctx, collector.URL)
	require.NoError(t, err)

	_, span := otel.Tracer("test").Start(ctx, "span")
	span.End()
	counter, err := otel.Meter("test").Int64Counter("test.counter")
	require.NoError(t, err)
	counter.Add(ctx, 1)
	require.NoError(t, shutdown(ctx))

	mu.Lock()
	defer mu.Unlock()
	for _, path := range []string{"/v1/traces", "/v1/metrics"} {
		e, ok := exports[path]
		require.True(t, ok, "no export to %s", path)
		assert.Equal(t, "from-env", e.header, path)
		assert.Contains(t, e.body, "dnstt-server", path)
		assert.Contains(t, e.body, "process.runtime.description", path)
		for _, arg := range os.Args[1:] {
			assert.False(t, strings.Contains(e.body, arg), "%s exports command argument %q", path, arg)
		}
		assert.False(t, strings.Contains(e.body, exe), "%s exports the executable path", path)
		assert.False(t, strings.Contains(e.body, "process.owner"), "%s exports the process owner", path)
	}
}
