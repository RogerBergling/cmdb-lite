package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	cveListSourceID   = "cve-list"
	cveListSourceName = "CVE Program CVE List V5"
	cveListRepoURL    = "https://github.com/CVEProject/cvelistV5"
	cveListRawBase    = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/"
	cisaADPSourceID   = "cisa-vulnrichment"
	cisaADPSourceName = "CISA Vulnrichment (CISA-ADP)"
	cisaVulnRepoURL   = "https://github.com/cisagov/vulnrichment"
)

var cweIDPattern = regexp.MustCompile(`CWE-\d+`)

type cveListCVSS struct {
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity"`
	VectorString string  `json:"vectorString"`
}

type cveListMetric struct {
	CVSSV40 *cveListCVSS     `json:"cvssV4_0"`
	CVSSV31 *cveListCVSS     `json:"cvssV3_1"`
	CVSSV30 *cveListCVSS     `json:"cvssV3_0"`
	CVSSV2  *cveListCVSS     `json:"cvssV2_0"`
	Other   *json.RawMessage `json:"other"`
}

type cveListProblemDescription struct {
	Lang        string `json:"lang"`
	Type        string `json:"type"`
	CWEID       string `json:"cweId"`
	Description string `json:"description"`
}

type cveListProblemType struct {
	Descriptions []cveListProblemDescription `json:"descriptions"`
}

type cveListReference struct {
	URL string `json:"url"`
}

type cveListAffected struct {
	Vendor  string   `json:"vendor"`
	Product string   `json:"product"`
	CPEs    []string `json:"cpes"`
}

type cveListContainer struct {
	ProviderMetadata struct {
		ShortName   string `json:"shortName"`
		DateUpdated string `json:"dateUpdated"`
	} `json:"providerMetadata"`
	Title        string               `json:"title"`
	Descriptions []nvdDescription     `json:"descriptions"`
	Metrics      []cveListMetric      `json:"metrics"`
	ProblemTypes []cveListProblemType `json:"problemTypes"`
	References   []cveListReference   `json:"references"`
	Affected     []cveListAffected    `json:"affected"`
}

type cveListRecord struct {
	DataType    string `json:"dataType"`
	DataVersion string `json:"dataVersion"`
	CVEMetadata struct {
		CVEID             string `json:"cveId"`
		State             string `json:"state"`
		DatePublished     string `json:"datePublished"`
		DateUpdated       string `json:"dateUpdated"`
		AssignerShortName string `json:"assignerShortName"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA cveListContainer   `json:"cna"`
		ADP []cveListContainer `json:"adp"`
	} `json:"containers"`
}

type cveListSSVCContent struct {
	Version   string              `json:"version"`
	Timestamp string              `json:"timestamp"`
	Options   []map[string]string `json:"options"`
}

func cveListRawURL(cveID string) (string, bool) {
	parts := strings.Split(cveID, "-")
	if len(parts) != 3 || parts[0] != "CVE" || len(parts[1]) != 4 ||
		len(parts[2]) < 4 {
		return "", false
	}
	if _, err := strconv.Atoi(parts[1]); err != nil {
		return "", false
	}
	sequence, err := strconv.Atoi(parts[2])
	if err != nil || sequence < 0 {
		return "", false
	}
	group := strconv.Itoa(sequence/1000) + "xxx"
	return fmt.Sprintf("%s%s/%s/%s.json", cveListRawBase, parts[1], group,
		cveID), true
}

func cveListDescription(container *cveListContainer) string {
	for i := range container.Descriptions {
		desc := &container.Descriptions[i]
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(desc.Lang)), "en") {
			return strings.TrimSpace(desc.Value)
		}
	}
	for i := range container.Descriptions {
		value := strings.TrimSpace(container.Descriptions[i].Value)
		if value != "" {
			return value
		}
	}
	return ""
}

func cveListCVSSData(container *cveListContainer) (float64, string, string) {
	candidates := make([]*cveListCVSS, 0, 4)
	for i := range container.Metrics {
		metric := &container.Metrics[i]
		for _, candidate := range []*cveListCVSS{
			metric.CVSSV31, metric.CVSSV40, metric.CVSSV30, metric.CVSSV2,
		} {
			if candidate != nil {
				candidates = append(candidates, candidate)
			}
		}
	}
	for _, candidate := range candidates {
		score := candidate.BaseScore
		vector := strings.TrimSpace(candidate.VectorString)
		if score == 0 && strings.HasPrefix(vector, "CVSS:3") {
			score = cvssV3Score(vector)
		}
		if score <= 0 && strings.TrimSpace(candidate.BaseSeverity) == "" {
			continue
		}
		if score < 0 {
			score = 0
		}
		severity := normalizeSeverity(candidate.BaseSeverity, score)
		if severity == "unknown" && score > 0 {
			severity = cveSeverityFromScore(score)
		}
		return score, cveLimit(vector, 255), severity
	}
	return 0, "", ""
}

func cveListCWEValues(container *cveListContainer) []string {
	var values []string
	for i := range container.ProblemTypes {
		for j := range container.ProblemTypes[i].Descriptions {
			desc := &container.ProblemTypes[i].Descriptions[j]
			if desc.CWEID != "" {
				values = append(values, strings.ToUpper(desc.CWEID))
				continue
			}
			if strings.EqualFold(desc.Type, "CWE") {
				values = append(values, cweIDPattern.FindAllString(desc.Description, -1)...)
			}
		}
	}
	return dedupeStrings(values, 50)
}

func cveListReferenceURLs(container *cveListContainer) []string {
	urls := make([]string, 0, len(container.References))
	for i := range container.References {
		urls = append(urls, container.References[i].URL)
	}
	return urls
}

func cveListSSVC(container *cveListContainer) map[string]string {
	for i := range container.Metrics {
		metric := &container.Metrics[i]
		if metric.Other == nil {
			continue
		}
		var other struct {
			Type    string          `json:"type"`
			Content json.RawMessage `json:"content"`
		}
		if err := json.Unmarshal(*metric.Other, &other); err != nil ||
			!strings.EqualFold(strings.TrimSpace(other.Type), "ssvc") {
			continue
		}
		var content cveListSSVCContent
		if err := json.Unmarshal(other.Content, &content); err != nil ||
			len(content.Options) == 0 {
			continue
		}
		result := make(map[string]string)
		for _, option := range content.Options {
			for key, value := range option {
				normalized := strings.ToLower(strings.TrimSpace(key))
				switch normalized {
				case "exploitation":
					result["exploitation"] = cveLimit(value, 63)
				case "automatable":
					result["automatable"] = cveLimit(value, 63)
				case "technical impact":
					result["technical_impact"] = cveLimit(value, 63)
				default:
					result[strings.ReplaceAll(normalized, " ", "_")] =
						cveLimit(value, 63)
				}
			}
		}
		if content.Version != "" {
			result["version"] = cveLimit(content.Version, 31)
		}
		if content.Timestamp != "" {
			result["timestamp"] = cveLimit(content.Timestamp, 31)
		}
		if len(result) > 0 {
			return result
		}
	}
	return nil
}

func cveListCISAEnrichment(container *cveListContainer) map[string]any {
	result := make(map[string]any)
	if date := normalizeHTTPDate(container.ProviderMetadata.DateUpdated); date != "" {
		result["cisa_adp_updated"] = date
	}
	var cpes []string
	for i := range container.Affected {
		cpes = append(cpes, container.Affected[i].CPEs...)
	}
	cpes = dedupeStrings(cpes, 50)
	if len(cpes) > 0 {
		result["cisa_cpes"] = cpes
	}
	for i := range container.Metrics {
		metric := &container.Metrics[i]
		if metric.Other == nil {
			continue
		}
		var other struct {
			Type    string          `json:"type"`
			Content json.RawMessage `json:"content"`
		}
		if json.Unmarshal(*metric.Other, &other) != nil ||
			!strings.EqualFold(strings.TrimSpace(other.Type), "kev") {
			continue
		}
		var kev struct {
			DateAdded string `json:"dateAdded"`
		}
		if json.Unmarshal(other.Content, &kev) == nil {
			result["cisa_kev_adp"] = true
			if kev.DateAdded != "" {
				result["cisa_kev_date_added"] = cveLimit(kev.DateAdded, 31)
			}
		}
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

func parseCVEListRecord(raw []byte, cveID string) (cveEnrichmentRecord,
	cveEnrichmentRecord, bool, error) {
	var record cveListRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return cveEnrichmentRecord{}, cveEnrichmentRecord{}, false, err
	}
	if record.DataType != "" && !strings.EqualFold(record.DataType, "CVE_RECORD") {
		return cveEnrichmentRecord{}, cveEnrichmentRecord{}, false,
			fmt.Errorf("CVE List record has unexpected dataType")
	}
	if id := strings.TrimSpace(record.CVEMetadata.CVEID); id != "" &&
		!strings.EqualFold(id, cveID) {
		return cveEnrichmentRecord{}, cveEnrichmentRecord{}, false,
			fmt.Errorf("CVE List record ID mismatch")
	}
	state := strings.ToUpper(strings.TrimSpace(record.CVEMetadata.State))
	if state != "" && state != "PUBLISHED" {
		return cveEnrichmentRecord{CVEID: cveID, Status: "not_found"},
			cveEnrichmentRecord{CVEID: cveID, Status: "not_found"}, false, nil
	}
	cna := record.Containers.CNA
	cnaScore, cnaVector, cnaSeverity := cveListCVSSData(&cna)
	cnaRecord := cveEnrichmentRecord{
		CVEID:       cveID,
		Status:      "ok",
		Title:       cveLimit(strings.TrimSpace(cna.Title), 500),
		Description: cveLimit(cveListDescription(&cna), 16000),
		Severity:    cnaSeverity,
		CVSSScore:   cnaScore,
		CVSSVector:  cnaVector,
		Published:   normalizeHTTPDate(record.CVEMetadata.DatePublished),
		Modified:    normalizeHTTPDate(record.CVEMetadata.DateUpdated),
		CWE:         cveListCWEValues(&cna),
		References:  trustedReferences(cveListReferenceURLs(&cna)),
	}
	enrichment := make(map[string]any)
	if name := strings.TrimSpace(record.CVEMetadata.AssignerShortName); name != "" {
		enrichment["cve_assigner"] = cveLimit(name, 127)
	}
	if record.DataVersion != "" {
		enrichment["cve_record_version"] = cveLimit(record.DataVersion, 31)
	}
	if len(enrichment) > 0 {
		cnaRecord.Enrichment = enrichment
	}

	var cisaADP *cveListContainer
	for i := range record.Containers.ADP {
		adp := &record.Containers.ADP[i]
		shortName := strings.TrimSpace(adp.ProviderMetadata.ShortName)
		if strings.EqualFold(shortName, "CISA-ADP") ||
			strings.Contains(strings.ToLower(adp.ProviderMetadata.ShortName), "cisa") {
			cisaADP = adp
			break
		}
	}
	if cisaADP == nil {
		return cnaRecord, cveEnrichmentRecord{
			CVEID:  cveID,
			Status: "not_found",
		}, false, nil
	}
	score, vector, severity := cveListCVSSData(cisaADP)
	ssvc := cveListSSVC(cisaADP)
	cisaRecord := cveEnrichmentRecord{
		CVEID:      cveID,
		Status:     "ok",
		Severity:   severity,
		CVSSScore:  score,
		CVSSVector: vector,
		CWE:        cveListCWEValues(cisaADP),
		SSVC:       ssvc,
		References: trustedReferences(cveListReferenceURLs(cisaADP)),
		Enrichment: cveListCISAEnrichment(cisaADP),
	}
	return cnaRecord, cisaRecord, true, nil
}

func (c *cveSync) syncCVEList(ctx context.Context) {
	startedCNA := time.Now()
	pendingCNA, cnaErr := c.pendingEnrichment(ctx, cveListSourceID,
		cveEnrichmentBatchLimit)
	pendingCISA, cisaErr := c.pendingEnrichment(ctx, cisaADPSourceID,
		cveEnrichmentBatchLimit)
	if cnaErr != nil || cisaErr != nil {
		errorText := "cannot read CVE enrichment queue"
		if cnaErr != nil {
			errorText = cnaErr.Error()
		} else if cisaErr != nil {
			errorText = cisaErr.Error()
		}
		log.Printf("cve-sync: CVE List pending lookup failed: %s", errorText)
		_ = c.importMetaOnly(cveListSourceID, cveListSourceName, "cvelist-v5",
			cveListRepoURL, "error", errorText, "", time.Since(startedCNA))
		_ = c.importMetaOnly(cisaADPSourceID, cisaADPSourceName,
			"cisa-vulnrichment", cisaVulnRepoURL, "error", errorText, "",
			time.Since(startedCNA))
		return
	}
	pending := mergePendingCVEIDs(pendingCNA, pendingCISA)
	var cnaRecords []cveEnrichmentRecord
	var cisaRecords []cveEnrichmentRecord
	processed := 0
	errorsCount := 0
	lastModified := ""
	for _, cveID := range pending {
		rawURL, ok := cveListRawURL(cveID)
		if !ok {
			cnaRecords = append(cnaRecords, cveEnrichmentRecord{
				CVEID: cveID, Status: "not_found",
			})
			cisaRecords = append(cisaRecords, cveEnrichmentRecord{
				CVEID: cveID, Status: "not_found",
			})
			processed++
			continue
		}
		raw, modified, status, err := c.fetchOptionalBytes(ctx, rawURL, 2<<20)
		if err != nil {
			log.Printf("cve-sync: CVE List fetch %s failed: %v", cveID, err)
			errorsCount++
			continue
		}
		if status == 404 {
			cnaRecords = append(cnaRecords, cveEnrichmentRecord{
				CVEID: cveID, Status: "not_found",
			})
			cisaRecords = append(cisaRecords, cveEnrichmentRecord{
				CVEID: cveID, Status: "not_found",
			})
			processed++
			continue
		}
		if modified != "" {
			lastModified = modified
		}
		cnaRecord, cisaRecord, _, parseErr := parseCVEListRecord(raw, cveID)
		if parseErr != nil {
			log.Printf("cve-sync: CVE List parse %s failed: %v", cveID, parseErr)
			errorsCount++
			continue
		}
		cnaRecords = append(cnaRecords, cnaRecord)
		cisaRecords = append(cisaRecords, cisaRecord)
		processed++
	}
	c.importEnrichmentSource(cveListSourceID, cveListSourceName, "cvelist-v5",
		cveListRepoURL, lastModified, cnaRecords, processed, errorsCount,
		startedCNA)
	c.importEnrichmentSource(cisaADPSourceID, cisaADPSourceName,
		"cisa-vulnrichment", cisaVulnRepoURL, lastModified, cisaRecords,
		processed, errorsCount, startedCNA)
}
