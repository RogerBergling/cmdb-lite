package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"
)

const (
	osvAPISourceID   = "osv-dev"
	osvAPISourceName = "OSV.dev vulnerability API"
	osvAPIBaseURL    = "https://api.osv.dev/v1/vulns/"
	osvAPIRepoURL    = "https://osv.dev/"
	githubSourceID   = "github-advisory"
	githubSourceName = "GitHub Advisory Database"
	githubRepoURL    = "https://github.com/github/advisory-database"
	githubAPIBaseURL = "https://api.github.com/advisories/"
)

func parseOSVEnrichment(raw []byte, cveID string) (cveEnrichmentRecord, error) {
	var record osvRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return cveEnrichmentRecord{}, err
	}
	if record.ID == "" {
		return cveEnrichmentRecord{}, fmt.Errorf("OSV record has no ID")
	}
	score, vector, severity := osvRecordScore(&record)
	recordEnrichment := map[string]any{"osv_id": cveLimit(record.ID, 63)}
	if record.Modified != "" {
		recordEnrichment["osv_modified"] = normalizeHTTPDate(record.Modified)
	}
	enrichment := cveEnrichmentRecord{
		CVEID:       cveID,
		Status:      "ok",
		Title:       cveLimit(strings.TrimSpace(record.Summary), 500),
		Description: cveLimit(strings.TrimSpace(record.Details), 16000),
		Severity:    severity,
		CVSSScore:   score,
		CVSSVector:  vector,
		Published:   normalizeHTTPDate(record.Published),
		Modified:    normalizeHTTPDate(record.Modified),
		CWE:         dedupeStrings(record.DatabaseSpecific.CWEIDs, 50),
		References:  osvRecordReferences(&record),
		Enrichment:  recordEnrichment,
	}
	var aliases []string
	for _, alias := range record.Aliases {
		alias = strings.TrimSpace(alias)
		if alias == "" || strings.EqualFold(alias, cveID) {
			continue
		}
		aliases = append(aliases, alias)
	}
	enrichment.Aliases = dedupeStrings(aliases, 50)
	return enrichment, nil
}

type githubCVSSData struct {
	Score        float64 `json:"score"`
	VectorString string  `json:"vector_string"`
}

type githubAdvisoryRecord struct {
	GHSAID         string         `json:"ghsa_id"`
	CVEID          string         `json:"cve_id"`
	Summary        string         `json:"summary"`
	Description    string         `json:"description"`
	Type           string         `json:"type"`
	Severity       string         `json:"severity"`
	CVSS           githubCVSSData `json:"cvss"`
	CVSSSeverities struct {
		V3 *githubCVSSData `json:"cvss_v3"`
		V4 *githubCVSSData `json:"cvss_v4"`
	} `json:"cvss_severities"`
	CWEs []struct {
		CWEID string `json:"cwe_id"`
		Name  string `json:"name"`
	} `json:"cwes"`
	References       []string `json:"references"`
	PublishedAt      string   `json:"published_at"`
	UpdatedAt        string   `json:"updated_at"`
	GitHubReviewedAt *string  `json:"github_reviewed_at"`
	WithdrawnAt      *string  `json:"withdrawn_at"`
}

func parseGitHubAdvisory(raw []byte, cveID string) (cveEnrichmentRecord, error) {
	var record githubAdvisoryRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return cveEnrichmentRecord{}, err
	}
	if record.GHSAID == "" {
		return cveEnrichmentRecord{}, fmt.Errorf("GitHub advisory has no GHSA ID")
	}
	if record.WithdrawnAt != nil && strings.TrimSpace(*record.WithdrawnAt) != "" {
		return cveEnrichmentRecord{CVEID: cveID, Status: "not_found"}, nil
	}
	cvss := record.CVSS
	if record.CVSSSeverities.V3 != nil && record.CVSSSeverities.V3.Score > 0 {
		cvss = *record.CVSSSeverities.V3
	} else if record.CVSSSeverities.V4 != nil &&
		record.CVSSSeverities.V4.Score > 0 {
		cvss = *record.CVSSSeverities.V4
	}
	score := cvss.Score
	vector := strings.TrimSpace(cvss.VectorString)
	if score == 0 && strings.HasPrefix(vector, "CVSS:3") {
		score = cvssV3Score(vector)
	}
	severity := normalizeSeverity(record.Severity, score)
	var cwes []string
	for i := range record.CWEs {
		if record.CWEs[i].CWEID != "" {
			cwes = append(cwes, strings.ToUpper(record.CWEs[i].CWEID))
		}
	}
	reviewed := record.GitHubReviewedAt != nil &&
		strings.TrimSpace(*record.GitHubReviewedAt) != ""
	enrichment := map[string]any{
		"github_advisories": []string{record.GHSAID},
		"github_reviewed":   reviewed,
	}
	if record.Type != "" {
		enrichment["github_type"] = cveLimit(record.Type, 31)
	}
	if record.Severity != "" {
		enrichment["github_severity"] = cveLimit(record.Severity, 31)
	}
	return cveEnrichmentRecord{
		CVEID:       cveID,
		Status:      "ok",
		Title:       cveLimit(strings.TrimSpace(record.Summary), 500),
		Description: cveLimit(strings.TrimSpace(record.Description), 16000),
		Severity:    severity,
		CVSSScore:   score,
		CVSSVector:  cveLimit(vector, 255),
		Published:   normalizeHTTPDate(record.PublishedAt),
		Modified:    normalizeHTTPDate(record.UpdatedAt),
		CWE:         dedupeStrings(cwes, 50),
		Aliases:     []string{record.GHSAID},
		References:  trustedReferences(record.References),
		Enrichment:  enrichment,
	}, nil
}

func (c *cveSync) syncOSVEnrichment(ctx context.Context) {
	started := time.Now()
	osvPending, osvErr := c.pendingEnrichment(ctx, osvAPISourceID,
		cveEnrichmentBatchLimit)
	githubPending, githubErr := c.pendingEnrichment(ctx, githubSourceID,
		cveEnrichmentBatchLimit)
	if osvErr != nil || githubErr != nil {
		errorText := "cannot read OSV enrichment queue"
		if osvErr != nil {
			errorText = osvErr.Error()
		} else if githubErr != nil {
			errorText = githubErr.Error()
		}
		log.Printf("cve-sync: OSV enrichment pending lookup failed: %s", errorText)
		_ = c.importMetaOnly(osvAPISourceID, osvAPISourceName, "osv-api",
			osvAPIRepoURL, "error", errorText, "", time.Since(started))
		_ = c.importMetaOnly(githubSourceID, githubSourceName,
			"github-advisory", githubRepoURL, "error", errorText, "",
			time.Since(started))
		return
	}
	pending := mergePendingCVEIDs(osvPending, githubPending)
	var osvRecords []cveEnrichmentRecord
	var githubRecords []cveEnrichmentRecord
	processedOSV := 0
	processedGithub := 0
	errorsOSV := 0
	errorsGithub := 0
	lastModified := ""
	for _, cveID := range pending {
		rawURL := osvAPIBaseURL + escapePathID(cveID)
		raw, modified, status, err := c.fetchOptionalBytes(ctx, rawURL, 4<<20)
		if err != nil {
			log.Printf("cve-sync: OSV fetch %s failed: %v", cveID, err)
			errorsOSV++
			errorsGithub++
			continue
		}
		if modified != "" {
			lastModified = modified
		}
		if status == 404 {
			osvRecords = append(osvRecords, cveEnrichmentRecord{
				CVEID: cveID, Status: "not_found",
			})
			githubRecords = append(githubRecords, cveEnrichmentRecord{
				CVEID: cveID, Status: "not_found",
			})
			processedOSV++
			processedGithub++
			continue
		}
		parsedOSV, parseErr := parseOSVEnrichment(raw, cveID)
		if parseErr != nil {
			log.Printf("cve-sync: OSV parse %s failed: %v", cveID, parseErr)
			errorsOSV++
			errorsGithub++
			continue
		}
		osvRecords = append(osvRecords, parsedOSV)
		processedOSV++

		var ghsaIDs []string
		for _, alias := range parsedOSV.Aliases {
			if strings.HasPrefix(alias, "GHSA-") {
				ghsaIDs = append(ghsaIDs, alias)
			}
		}
		ghsaIDs = dedupeStrings(ghsaIDs, 5)
		if len(ghsaIDs) == 0 {
			githubRecords = append(githubRecords, cveEnrichmentRecord{
				CVEID: cveID, Status: "not_found",
			})
			processedGithub++
			continue
		}
		var githubFound *cveEnrichmentRecord
		githubLookupFailed := false
		for _, ghsaID := range ghsaIDs {
			ghsaRaw, ghsaModified, ghsaStatus, ghsaErr := c.fetchOptionalBytes(
				ctx, githubAPIBaseURL+escapePathID(ghsaID), 4<<20)
			if ghsaErr != nil {
				log.Printf("cve-sync: GitHub advisory fetch %s failed: %v",
					ghsaID, ghsaErr)
				githubLookupFailed = true
				continue
			}
			if ghsaModified != "" {
				lastModified = ghsaModified
			}
			if ghsaStatus == 404 {
				continue
			}
			parsed, err := parseGitHubAdvisory(ghsaRaw, cveID)
			if err != nil {
				log.Printf("cve-sync: GitHub advisory parse %s failed: %v",
					ghsaID, err)
				githubLookupFailed = true
				continue
			}
			if parsed.Status == "not_found" {
				continue
			}
			githubFound = &parsed
			break
		}
		if githubLookupFailed && githubFound == nil {
			errorsGithub++
			continue
		}
		if githubFound == nil {
			githubRecords = append(githubRecords, cveEnrichmentRecord{
				CVEID: cveID, Status: "not_found",
			})
		} else {
			githubRecords = append(githubRecords, *githubFound)
		}
		processedGithub++
	}
	c.importEnrichmentSource(osvAPISourceID, osvAPISourceName, "osv-api",
		osvAPIRepoURL, lastModified, osvRecords, processedOSV, errorsOSV,
		started)
	c.importEnrichmentSource(githubSourceID, githubSourceName,
		"github-advisory", githubRepoURL, lastModified, githubRecords,
		processedGithub, errorsGithub, started)
}
