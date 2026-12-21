package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEUVDLookupAcceptsLargeRecordsWithinLimit(t *testing.T) {
	if euvdLookupResponseLimit < 8<<20 {
		t.Fatalf("EUVD lookup limit %d is too small for known large records",
			euvdLookupResponseLimit)
	}
	payloads := map[string][]byte{
		"/large": bytes.Repeat([]byte("x"), 8<<20),
		"/over":  bytes.Repeat([]byte("x"), int(euvdLookupResponseLimit)+1),
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, ok := payloads[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	}))
	defer server.Close()

	sync := &cveSync{client: server.Client()}
	data, _, status, err := sync.fetchOptionalBytes(context.Background(),
		server.URL+"/large", euvdLookupResponseLimit)
	if err != nil || status != http.StatusOK {
		t.Fatalf("large EUVD response rejected: status=%d err=%v", status, err)
	}
	if len(data) != 8<<20 {
		t.Fatalf("large EUVD response length = %d", len(data))
	}
	_, _, _, err = sync.fetchOptionalBytes(context.Background(),
		server.URL+"/over", euvdLookupResponseLimit)
	if err == nil || !strings.Contains(err.Error(), "response exceeds size limit") {
		t.Fatalf("oversized EUVD response error = %v", err)
	}
}
