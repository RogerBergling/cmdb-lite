package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	cveEnrichmentStale      = 7 * 24 * time.Hour
	cveEnrichmentBatchLimit = 100
)

type cveEnrichmentRecord struct {
	Type        string            `json:"type"`
	CVEID       string            `json:"cve_id"`
	Status      string            `json:"status,omitempty"`
	Title       string            `json:"title,omitempty"`
	Description string            `json:"description,omitempty"`
	Severity    string            `json:"severity,omitempty"`
	CVSSScore   float64           `json:"cvss_score,omitempty"`
	CVSSVector  string            `json:"cvss_vector,omitempty"`
	Published   string            `json:"published,omitempty"`
	Modified    string            `json:"modified,omitempty"`
	CWE         []string          `json:"cwe,omitempty"`
	SSVC        map[string]string `json:"ssvc,omitempty"`
	Aliases     []string          `json:"aliases,omitempty"`
	EUVDID      string            `json:"euvd_id,omitempty"`
	References  []cveReference    `json:"references,omitempty"`
	Enrichment  map[string]any    `json:"enrichment,omitempty"`
}

type cveEnrichmentPending struct {
	CVEID     string `json:"cve_id"`
	Status    string `json:"status"`
	FetchedAt string `json:"fetched_at"`
}

func (c *cveSync) pendingEnrichment(ctx context.Context, sourceID string,
	limit int) ([]string, error) {
	return c.pendingEnrichmentFiltered(ctx, sourceID, "", limit)
}

func (c *cveSync) pendingEnrichmentFiltered(ctx context.Context, sourceID,
	matchPrefix string, limit int) ([]string, error) {
	stale := time.Now().UTC().Add(-cveEnrichmentStale).Format("2006-01-02T15:04:05Z")
	var response struct {
		Items []cveEnrichmentPending `json:"items"`
	}
	params := map[string]any{
		"source_id":    sourceID,
		"stale_before": stale,
		"limit":        limit,
	}
	if matchPrefix != "" {
		params["match_prefix"] = matchPrefix
	}
	if err := c.rpc.callResult("cve.enrichment_pending", params,
		"cve-sync", &response); err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(response.Items))
	result := make([]string, 0, len(response.Items))
	for i := range response.Items {
		id := strings.TrimSpace(response.Items[i].CVEID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		result = append(result, id)
	}
	return result, nil
}

func mergePendingCVEIDs(lists ...[]string) []string {
	seen := make(map[string]bool)
	var result []string
	for _, list := range lists {
		for _, id := range list {
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			result = append(result, id)
		}
	}
	sort.Strings(result)
	if len(result) > cveEnrichmentBatchLimit {
		result = result[:cveEnrichmentBatchLimit]
	}
	return result
}

// fetchOptionalBytes fetches an HTTPS URL and returns HTTP 404 as a normal
// not-found result so per-CVE enrichment lookups are not treated as failures.
func (c *cveSync) fetchOptionalBytes(ctx context.Context, rawURL string,
	limit int64) ([]byte, string, int, error) {
	if !strings.HasPrefix(rawURL, "https://") {
		return nil, "", 0, errors.New("CVE source URL must use HTTPS")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", 0, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "cmdb-lite-cve-sync/"+version)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, resp.Header.Get("Last-Modified"), http.StatusNotFound, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, "", resp.StatusCode, err
	}
	if int64(len(data)) > limit {
		return nil, "", resp.StatusCode, errors.New("response exceeds size limit")
	}
	return data, resp.Header.Get("Last-Modified"), resp.StatusCode, nil
}

func (c *cveSync) writeEnrichmentAndImport(meta cveFeedMeta,
	records []cveEnrichmentRecord) error {
	file, err := os.CreateTemp("", "cmdb-cve-enrich-*.ndjson")
	if err != nil {
		return err
	}
	path := file.Name()
	defer os.Remove(path)
	_ = file.Chmod(0600)
	writer := bufio.NewWriterSize(file, 64<<10)
	encode := func(value any) error {
		line, err := json.Marshal(value)
		if err != nil {
			return err
		}
		if len(line) > 900<<10 {
			return fmt.Errorf("normalized CVE enrichment line is too long")
		}
		if _, err := writer.Write(append(line, '\n')); err != nil {
			return err
		}
		return nil
	}
	if err := encode(meta); err != nil {
		file.Close()
		return err
	}
	if meta.Status == "ok" {
		sorted := append([]cveEnrichmentRecord(nil), records...)
		sort.Slice(sorted, func(i, j int) bool {
			if sorted[i].CVEID != sorted[j].CVEID {
				return sorted[i].CVEID < sorted[j].CVEID
			}
			return sorted[i].Status < sorted[j].Status
		})
		for i := range sorted {
			record := sorted[i]
			record.Type = "enrichment"
			if record.Status == "" {
				record.Status = "ok"
			}
			if err := encode(record); err != nil {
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
	var result map[string]any
	if err := c.rpc.callResult("cve.import_file", map[string]any{"path": path},
		"cve-sync", &result); err != nil {
		return err
	}
	return nil
}

func (c *cveSync) importEnrichmentSource(sourceID, name, kind, sourceURL,
	lastModified string, records []cveEnrichmentRecord, processed int,
	errorsCount int, started time.Time) {
	status := "ok"
	errorText := ""
	if processed == 0 && errorsCount > 0 {
		status = "error"
		errorText = fmt.Sprintf("%d enrichment requests failed", errorsCount)
	} else if errorsCount > 0 {
		errorText = fmt.Sprintf("%d enrichment requests failed; retry next sync",
			errorsCount)
	}
	found := 0
	for i := range records {
		if records[i].Status == "" || records[i].Status == "ok" {
			found++
		}
	}
	meta := cveFeedMeta{
		Type:           "meta",
		SourceID:       sourceID,
		Name:           name,
		Kind:           kind,
		URL:            sourceURL,
		Status:         status,
		Error:          cveLimit(errorText, 511),
		SyncedAt:       cveNow(),
		LastModified:   cveLimit(lastModified, 31),
		AdvisoryCount:  found,
		MatchCount:     0,
		DurationMillis: time.Since(started).Milliseconds(),
	}
	if err := c.writeEnrichmentAndImport(meta, records); err != nil {
		log.Printf("cve-sync: import %s failed: %v", sourceID, err)
		return
	}
	log.Printf("cve-sync: %s status=%s enriched=%d processed=%d errors=%d duration=%s",
		sourceID, status, found, processed, errorsCount,
		time.Since(started).Round(time.Millisecond))
}

func dedupeStrings(values []string, max int) []string {
	seen := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
		if max > 0 && len(result) >= max {
			break
		}
	}
	return result
}

func splitLines(value string) []string {
	return dedupeStrings(strings.FieldsFunc(value, func(r rune) bool {
		return r == '\n' || r == '\r'
	}), 50)
}

func trustedReferences(urls []string) []cveReference {
	seen := make(map[string]bool, len(urls))
	refs := make([]cveReference, 0, 16)
	for _, raw := range urls {
		raw = strings.TrimSpace(raw)
		if raw == "" || seen[raw] || len(refs) >= 50 || !cveTrustedURL(raw) {
			continue
		}
		seen[raw] = true
		refs = append(refs, cveReference{
			Type: "REFERENCE",
			URL:  cveLimit(raw, 1024),
		})
	}
	return refs
}

func escapePathID(value string) string {
	return url.PathEscape(value)
}

func normalizeHTTPDate(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999",
		"2006-01-02T15:04:05",
		"Jan 2, 2006, 3:04:05 PM",
	} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC().Format("2006-01-02T15:04:05Z")
		}
	}
	return cveLimit(value, 31)
}
