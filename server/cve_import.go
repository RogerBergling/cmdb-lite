package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"sort"
)

const (
	cveImportChunkRecords = 500
	cveImportChunkBytes   = 512 << 10
	cveImportMaxLineBytes = 900 << 10
)

// cveImportWriter batches normalized CVE feed records into bounded NDJSON
// files. Each chunk is a short RPC call so interactive requests can interleave
// while a large feed sync is importing.
type cveImportWriter struct {
	c       *cveSync
	meta    cveFeedMeta
	stamp   string
	buffer  bytes.Buffer
	records int
	scope   []string
}

func newCVEImportWriter(c *cveSync, meta cveFeedMeta) *cveImportWriter {
	return &cveImportWriter{c: c, meta: meta, stamp: cveNow()}
}

func (w *cveImportWriter) setScope(scope []string) {
	w.scope = append([]string(nil), scope...)
}

func (w *cveImportWriter) encode(writer *bufio.Writer, value any) error {
	line, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(line) > cveImportMaxLineBytes {
		return errors.New("normalized CVE feed line is too long")
	}
	if _, err := writer.Write(append(line, '\n')); err != nil {
		return err
	}
	return nil
}

func (w *cveImportWriter) add(value any) error {
	line, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(line) > cveImportMaxLineBytes {
		return errors.New("normalized CVE feed line is too long")
	}
	if w.records > 0 &&
		(w.records >= cveImportChunkRecords ||
			w.buffer.Len()+len(line)+1 > cveImportChunkBytes) {
		if err := w.flush(false); err != nil {
			return err
		}
	}
	w.buffer.Write(line)
	w.buffer.WriteByte('\n')
	w.records++
	return nil
}

func (w *cveImportWriter) flush(final bool) error {
	if !final && w.records == 0 {
		return nil
	}
	file, err := os.CreateTemp("", "cmdb-cve-*.ndjson")
	if err != nil {
		return err
	}
	path := file.Name()
	defer os.Remove(path)
	_ = file.Chmod(0600)
	writer := bufio.NewWriterSize(file, 64<<10)
	if err := w.encode(writer, w.meta); err != nil {
		file.Close()
		return err
	}
	if w.buffer.Len() > 0 {
		if _, err := writer.Write(w.buffer.Bytes()); err != nil {
			file.Close()
			return err
		}
	}
	if final && w.meta.Status == "ok" {
		scope := append([]string(nil), w.scope...)
		sort.Strings(scope)
		for _, cveID := range scope {
			if cveID == "" {
				continue
			}
			if err := w.encode(writer, cveFeedScope{Type: "scope", CVEID: cveID}); err != nil {
				file.Close()
				return err
			}
		}
	}
	if err := writer.Flush(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	params := map[string]any{"path": path, "stamp": w.stamp}
	if final {
		params["stale_before"] = w.stamp
	} else {
		params["resolve_stale"] = false
	}
	var result map[string]any
	if err := w.c.rpc.callResult("cve.import_file", params, "cve-sync", &result); err != nil {
		return err
	}
	w.buffer.Reset()
	w.records = 0
	return nil
}

func (w *cveImportWriter) finish() error {
	return w.flush(true)
}
