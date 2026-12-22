package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

type capturedImportChunk struct {
	path    string
	params  map[string]any
	meta    map[string]any
	records []map[string]any
	scope   []string
}

func startImportCaptureServer(t *testing.T, p *pipeRPC) (<-chan capturedImportChunk, <-chan error) {
	t.Helper()
	chunks := make(chan capturedImportChunk, 16)
	errs := make(chan error, 1)
	go func() {
		for {
			line, err := p.requests.ReadBytes('\n')
			if err != nil {
				return
			}
			var request map[string]any
			if err := json.Unmarshal(line, &request); err != nil {
				errs <- fmt.Errorf("decode request: %w", err)
				return
			}
			if request["method"] != "cve.import_file" {
				errs <- fmt.Errorf("unexpected method %v", request["method"])
				return
			}
			params, _ := request["params"].(map[string]any)
			path, _ := params["path"].(string)
			data, err := os.ReadFile(path)
			if err != nil {
				errs <- fmt.Errorf("read import chunk: %w", err)
				return
			}
			chunk := capturedImportChunk{
				path:   path,
				params: params,
			}
			lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
			for i, raw := range lines {
				var object map[string]any
				if err := json.Unmarshal([]byte(raw), &object); err != nil {
					errs <- fmt.Errorf("decode chunk line %d: %w", i, err)
					return
				}
				switch {
				case i == 0:
					chunk.meta = object
				case object["type"] == "scope":
					cveID, _ := object["cve_id"].(string)
					chunk.scope = append(chunk.scope, cveID)
				default:
					chunk.records = append(chunk.records, object)
				}
			}
			chunks <- chunk
			payload, err := json.Marshal(map[string]any{
				"id": request["id"], "ok": true, "result": map[string]any{},
			})
			if err != nil {
				errs <- err
				return
			}
			if _, err := p.responses.Write(append(payload, '\n')); err != nil {
				return
			}
		}
	}()
	return chunks, errs
}

func collectImportChunks(t *testing.T, chunks <-chan capturedImportChunk,
	errs <-chan error, count int) []capturedImportChunk {
	t.Helper()
	result := make([]capturedImportChunk, 0, count)
	for len(result) < count {
		select {
		case err := <-errs:
			t.Fatal(err)
		case chunk := <-chunks:
			result = append(result, chunk)
		}
	}
	select {
	case err := <-errs:
		t.Fatal(err)
	default:
	}
	return result
}

func TestCVEImportWriterChunksAndMarksFinalChunk(t *testing.T) {
	p := newPipeRPC(t)
	chunks, errs := startImportCaptureServer(t, p)
	sync := &cveSync{rpc: p.client}
	meta := cveFeedMeta{
		Type:          "meta",
		SourceID:      "ubuntu:24.04",
		Name:          "Ubuntu 24.04 LTS",
		Kind:          "ubuntu-oval",
		URL:           "https://example.test/ubuntu.oval",
		Status:        "ok",
		SyncedAt:      "2026-12-22T12:00:00Z",
		AdvisoryCount: 1205,
	}
	writer := newCVEImportWriter(sync, meta)
	writer.stamp = "2026-12-22T12:00:00Z"
	writer.setScope([]string{"CVE-2024-0002", "CVE-2024-0001"})

	for i := 0; i < 1205; i++ {
		if err := writer.add(map[string]any{
			"type": "match", "seq": i,
			"cve_id": fmt.Sprintf("CVE-2024-%04d", i),
		}); err != nil {
			t.Fatalf("add record %d: %v", i, err)
		}
	}
	if err := writer.finish(); err != nil {
		t.Fatalf("finish import: %v", err)
	}

	captured := collectImportChunks(t, chunks, errs, 3)
	wantSizes := []int{500, 500, 205}
	seq := 0
	for index, chunk := range captured {
		if chunk.meta["type"] != "meta" ||
			chunk.meta["source_id"] != "ubuntu:24.04" ||
			chunk.meta["status"] != "ok" {
			t.Fatalf("chunk %d meta = %v", index, chunk.meta)
		}
		if chunk.params["stamp"] != writer.stamp {
			t.Fatalf("chunk %d stamp = %v, want %s", index,
				chunk.params["stamp"], writer.stamp)
		}
		if len(chunk.records) != wantSizes[index] {
			t.Fatalf("chunk %d records = %d, want %d", index,
				len(chunk.records), wantSizes[index])
		}
		for _, record := range chunk.records {
			if int(record["seq"].(float64)) != seq {
				t.Fatalf("chunk %d record seq = %v, want %d", index,
					record["seq"], seq)
			}
			seq++
		}
		isFinal := index == len(captured)-1
		if isFinal {
			if chunk.params["stale_before"] != writer.stamp {
				t.Fatalf("final stale_before = %v, want %s",
					chunk.params["stale_before"], writer.stamp)
			}
			if _, exists := chunk.params["resolve_stale"]; exists {
				t.Fatalf("final chunk unexpected resolve_stale: %v",
					chunk.params["resolve_stale"])
			}
			if len(chunk.scope) != 2 ||
				chunk.scope[0] != "CVE-2024-0001" ||
				chunk.scope[1] != "CVE-2024-0002" {
				t.Fatalf("final scope = %v", chunk.scope)
			}
		} else {
			if resolve, ok := chunk.params["resolve_stale"].(bool); !ok || resolve {
				t.Fatalf("chunk %d resolve_stale = %v, want false", index,
					chunk.params["resolve_stale"])
			}
			if _, exists := chunk.params["stale_before"]; exists {
				t.Fatalf("chunk %d unexpected stale_before: %v", index,
					chunk.params["stale_before"])
			}
			if len(chunk.scope) != 0 {
				t.Fatalf("chunk %d unexpected scope: %v", index, chunk.scope)
			}
		}
		if _, err := os.Stat(chunk.path); !os.IsNotExist(err) {
			t.Fatalf("chunk %d temp file still exists: %v", index, err)
		}
	}
	if seq != 1205 {
		t.Fatalf("emitted %d records, want 1205", seq)
	}
}

func TestCVEImportWriterChunksBySize(t *testing.T) {
	p := newPipeRPC(t)
	chunks, errs := startImportCaptureServer(t, p)
	writer := newCVEImportWriter(&cveSync{rpc: p.client}, cveFeedMeta{
		Type: "meta", SourceID: "debian:trixie", Name: "Debian trixie",
		Kind: "debian-oval", Status: "ok",
	})
	writer.stamp = "2026-12-22T12:00:00Z"
	large := strings.Repeat("x", 300<<10)
	for seq := 0; seq < 2; seq++ {
		if err := writer.add(map[string]any{
			"type": "match", "seq": seq, "evidence": large,
		}); err != nil {
			t.Fatalf("add record %d: %v", seq, err)
		}
	}
	if err := writer.finish(); err != nil {
		t.Fatalf("finish import: %v", err)
	}

	captured := collectImportChunks(t, chunks, errs, 2)
	for index, chunk := range captured {
		if len(chunk.records) != 1 {
			t.Fatalf("chunk %d records = %d, want 1", index,
				len(chunk.records))
		}
		if int(chunk.records[0]["seq"].(float64)) != index {
			t.Fatalf("chunk %d seq = %v, want %d", index,
				chunk.records[0]["seq"], index)
		}
	}
	if resolve, ok := captured[0].params["resolve_stale"].(bool); !ok || resolve {
		t.Fatalf("first chunk resolve_stale = %v, want false",
			captured[0].params["resolve_stale"])
	}
	if captured[1].params["stale_before"] != writer.stamp {
		t.Fatalf("final stale_before = %v, want %s",
			captured[1].params["stale_before"], writer.stamp)
	}
}

func TestCVEImportWriterMetaOnlyError(t *testing.T) {
	p := newPipeRPC(t)
	chunks, errs := startImportCaptureServer(t, p)
	writer := newCVEImportWriter(&cveSync{rpc: p.client}, cveFeedMeta{
		Type: "meta", SourceID: "kali:rolling", Name: "Kali rolling",
		Kind: "kali-oval", Status: "error", Error: "upstream unavailable",
	})
	writer.stamp = "2026-12-22T12:00:00Z"
	if err := writer.finish(); err != nil {
		t.Fatalf("finish import: %v", err)
	}
	captured := collectImportChunks(t, chunks, errs, 1)
	chunk := captured[0]
	if len(chunk.records) != 0 {
		t.Fatalf("error feed records = %d, want 0", len(chunk.records))
	}
	if chunk.meta["status"] != "error" ||
		chunk.meta["error"] != "upstream unavailable" {
		t.Fatalf("error feed meta = %v", chunk.meta)
	}
	if chunk.params["stale_before"] != writer.stamp {
		t.Fatalf("error feed stale_before = %v, want %s",
			chunk.params["stale_before"], writer.stamp)
	}
}
