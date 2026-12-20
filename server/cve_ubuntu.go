package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	cveUbuntuStatusSource = "ubuntu-cve"
	cveUbuntuStatusBase   = "https://ubuntu.com/security/cves/"
	cveUbuntuStatusBatch  = 200
)

type ubuntuPackageStatus struct {
	ReleaseCodename string `json:"release_codename"`
	Status          string `json:"status"`
	Description     string `json:"description"`
	Pocket          string `json:"pocket"`
}

type ubuntuPackage struct {
	Name     string                `json:"name"`
	Statuses []ubuntuPackageStatus `json:"statuses"`
}

type ubuntuCVEDocument struct {
	ID       string          `json:"id"`
	Status   string          `json:"status"`
	Packages []ubuntuPackage `json:"packages"`
	Notes    []struct {
		Note string `json:"note"`
	} `json:"notes"`
}

type cveUbuntuAPIMatch struct {
	ID                 string `json:"id"`
	CVEID              string `json:"cve_id"`
	SourceID           string `json:"source_id"`
	PackageName        string `json:"package_name"`
	SourcePackage      string `json:"source_package"`
	VendorStatus       string `json:"vendor_status"`
	VendorStatusSource string `json:"vendor_status_source"`
}

type cveVendorStatusRecord struct {
	Type               string `json:"type"`
	MatchID            string `json:"match_id"`
	VendorStatus       string `json:"vendor_status"`
	VendorStatusSource string `json:"vendor_status_source"`
	VendorStatusNote   string `json:"vendor_status_note,omitempty"`
}

type cveVendorCacheRecord struct {
	Type   string `json:"type"`
	CVEID  string `json:"cve_id"`
	Status string `json:"status"`
}

func mapUbuntuVendorStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "released", "fixed":
		return "fixed"
	case "not-affected", "not_affected", "dne":
		return "not_affected"
	case "needs-triage", "pending", "under_investigation":
		return "under_investigation"
	case "ignored", "ignored-fix":
		return "will_not_fix"
	case "deferred":
		return "no_fix_yet"
	case "affected", "vulnerable":
		return "affected"
	default:
		return "unknown"
	}
}

func ubuntuStatusPriority(mapped string) int {
	switch mapped {
	case "fixed":
		return 6
	case "not_affected":
		return 5
	case "will_not_fix":
		return 4
	case "under_investigation":
		return 3
	case "no_fix_yet":
		return 2
	case "affected":
		return 1
	default:
		return 0
	}
}

func ubuntuStatusForMatch(doc *ubuntuCVEDocument, match cveUbuntuAPIMatch) (string, string) {
	release := strings.TrimPrefix(strings.TrimSpace(match.SourceID), "ubuntu:")
	codename := ubuntuCodename(release)
	if codename == "" {
		return "unknown", fmt.Sprintf("Unknown Ubuntu release %q", release)
	}
	candidates := make([]string, 0, 2)
	for _, value := range []string{match.SourcePackage, match.PackageName} {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		seen := false
		for _, existing := range candidates {
			if strings.EqualFold(existing, value) {
				seen = true
				break
			}
		}
		if !seen {
			candidates = append(candidates, value)
		}
	}
	for _, candidate := range candidates {
		for i := range doc.Packages {
			pkg := &doc.Packages[i]
			if !strings.EqualFold(strings.TrimSpace(pkg.Name), candidate) {
				continue
			}
			bestMapped := ""
			bestPriority := -1
			bestRaw := ""
			bestDescription := ""
			for j := range pkg.Statuses {
				status := &pkg.Statuses[j]
				if !strings.EqualFold(strings.TrimSpace(status.ReleaseCodename), codename) {
					continue
				}
				mapped := mapUbuntuVendorStatus(status.Status)
				priority := ubuntuStatusPriority(mapped)
				if priority > bestPriority {
					bestMapped = mapped
					bestPriority = priority
					bestRaw = strings.TrimSpace(status.Status)
					bestDescription = strings.TrimSpace(status.Description)
				}
			}
			if bestMapped == "" {
				continue
			}
			if strings.EqualFold(bestRaw, "DNE") && bestDescription == "" {
				bestDescription = "Package not present in release"
			}
			note := fmt.Sprintf("Ubuntu %s %s: %s", codename, pkg.Name, bestRaw)
			if bestDescription != "" {
				note += " - " + bestDescription
			}
			return bestMapped, cveLimit(cleanSingleLine(note), 1023)
		}
	}
	return "unknown", cveLimit(cleanSingleLine(fmt.Sprintf(
		"Ubuntu CVE data has no %s status for package %s",
		codename, strings.Join(candidates, "/"))), 1023)
}

func (c *cveSync) fetchUbuntuCVEStatus(ctx context.Context, cveID string) ([]byte, int, error) {
	statusURL := cveUbuntuStatusBase + url.PathEscape(cveID) + ".json"
	data, _, code, err := c.fetchOptionalBytes(ctx, statusURL, 2<<20)
	return data, code, err
}

func (c *cveSync) writeVendorStatusAndImport(meta cveFeedMeta,
	cacheRecords []cveVendorCacheRecord,
	statusRecords []cveVendorStatusRecord) error {
	file, err := os.CreateTemp("", "cmdb-cve-vendor-status-*.ndjson")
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
			return fmt.Errorf("normalized CVE vendor status line is too long")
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
		for _, record := range cacheRecords {
			record.Type = "cache"
			if err := encode(record); err != nil {
				file.Close()
				return err
			}
		}
		sorted := append([]cveVendorStatusRecord(nil), statusRecords...)
		sort.Slice(sorted, func(i, j int) bool {
			if sorted[i].MatchID != sorted[j].MatchID {
				return sorted[i].MatchID < sorted[j].MatchID
			}
			return sorted[i].VendorStatus < sorted[j].VendorStatus
		})
		for _, record := range sorted {
			record.Type = "vendor_status"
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
	return c.rpc.callResult("cve.import_file", map[string]any{"path": path},
		"cve-sync", &result)
}

type ubuntuFetchResult struct {
	cveID string
	data  []byte
	code  int
	err   error
}

func (c *cveSync) syncUbuntuVendorStatuses(ctx context.Context) {
	started := time.Now()
	var response struct {
		Items []cveUbuntuAPIMatch `json:"items"`
	}
	if err := c.rpc.callResult("cve.matches_list", map[string]any{},
		"cve-sync", &response); err != nil {
		log.Printf("cve-sync: cannot list active matches for Ubuntu vendor status: %v", err)
		return
	}
	byCVE := make(map[string][]cveUbuntuAPIMatch)
	needed := make(map[string]bool)
	for i := range response.Items {
		match := response.Items[i]
		if match.ID == "" || match.CVEID == "" ||
			!strings.HasPrefix(match.SourceID, "ubuntu:") {
			continue
		}
		byCVE[match.CVEID] = append(byCVE[match.CVEID], match)
		if strings.TrimSpace(match.VendorStatus) == "" ||
			match.VendorStatusSource != cveUbuntuStatusSource {
			needed[match.CVEID] = true
		}
	}
	if len(byCVE) == 0 {
		return
	}
	pending, err := c.pendingEnrichmentFiltered(ctx, cveUbuntuStatusSource,
		"ubuntu:", 500)
	if err != nil {
		log.Printf("cve-sync: cannot list pending Ubuntu CVE statuses: %v", err)
	} else {
		for _, cveID := range pending {
			if _, exists := byCVE[cveID]; exists {
				needed[cveID] = true
			}
		}
	}
	if len(needed) == 0 {
		return
	}
	candidates := make([]string, 0, len(needed))
	for cveID := range needed {
		candidates = append(candidates, cveID)
	}
	sort.Strings(candidates)
	if len(candidates) > cveUbuntuStatusBatch {
		candidates = candidates[:cveUbuntuStatusBatch]
	}
	results := make([]ubuntuFetchResult, len(candidates))
	workers := 4
	if len(candidates) < workers {
		workers = len(candidates)
	}
	jobs := make(chan int)
	var wait sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for index := range jobs {
				cveID := candidates[index]
				data, code, fetchErr := c.fetchUbuntuCVEStatus(ctx, cveID)
				results[index] = ubuntuFetchResult{
					cveID: cveID, data: data, code: code, err: fetchErr,
				}
			}
		}()
	}
	for index := range candidates {
		jobs <- index
	}
	close(jobs)
	wait.Wait()

	var cacheRecords []cveVendorCacheRecord
	var statusRecords []cveVendorStatusRecord
	processed := 0
	errorsCount := 0
	for i := range results {
		result := &results[i]
		if result.err != nil {
			errorsCount++
			continue
		}
		if result.code == 404 {
			cacheRecords = append(cacheRecords, cveVendorCacheRecord{
				CVEID: result.cveID, Status: "not_found",
			})
			processed++
			continue
		}
		if result.code != 200 {
			errorsCount++
			continue
		}
		var doc ubuntuCVEDocument
		if err := json.Unmarshal(result.data, &doc); err != nil {
			errorsCount++
			continue
		}
		cacheRecords = append(cacheRecords, cveVendorCacheRecord{
			CVEID: result.cveID, Status: "ok",
		})
		processed++
		for _, match := range byCVE[result.cveID] {
			vendorStatus, note := ubuntuStatusForMatch(&doc, match)
			statusRecords = append(statusRecords, cveVendorStatusRecord{
				MatchID:            match.ID,
				VendorStatus:       vendorStatus,
				VendorStatusSource: cveUbuntuStatusSource,
				VendorStatusNote:   note,
			})
		}
	}
	status := "ok"
	errorText := ""
	if processed == 0 && errorsCount > 0 {
		status = "error"
		errorText = fmt.Sprintf("%d Ubuntu CVE status requests failed", errorsCount)
	} else if errorsCount > 0 {
		errorText = fmt.Sprintf("%d Ubuntu CVE status requests failed; retry next sync",
			errorsCount)
	}
	meta := cveFeedMeta{
		Type:           "meta",
		SourceID:       cveUbuntuStatusSource,
		Name:           "Ubuntu CVE vendor statuses",
		Kind:           "ubuntu-cve-status",
		URL:            cveUbuntuStatusBase,
		Status:         status,
		Error:          cveLimit(errorText, 511),
		SyncedAt:       cveNow(),
		AdvisoryCount:  processed,
		MatchCount:     len(statusRecords),
		DurationMillis: time.Since(started).Milliseconds(),
	}
	if err := c.writeVendorStatusAndImport(meta, cacheRecords, statusRecords); err != nil {
		log.Printf("cve-sync: import %s failed: %v", cveUbuntuStatusSource, err)
		return
	}
	log.Printf("cve-sync: %s status=%s cves=%d matches=%d errors=%d duration=%s",
		cveUbuntuStatusSource, status, processed, len(statusRecords), errorsCount,
		time.Since(started).Round(time.Millisecond))
}
