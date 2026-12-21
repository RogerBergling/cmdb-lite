package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/url"
	"strings"
	"time"
)

const (
	euvdSourceID      = "euvd"
	euvdSourceName    = "ENISA EU Vulnerability Database"
	euvdMappingURL    = "https://euvdservices.enisa.europa.eu/api/dump/cve-euvd-mapping"
	euvdLookupBaseURL = "https://euvdservices.enisa.europa.eu/api/enisaid?id="
	euvdPortalURL     = "https://euvd.enisa.europa.eu/"
	// Some EUVD records include large advisory arrays that push the JSON
	// response past 4 MiB even though only the top-level fields are parsed.
	euvdLookupResponseLimit = 16 << 20
)

type euvdProduct struct {
	Product struct {
		Name   string `json:"name"`
		Vendor struct {
			Name string `json:"name"`
		} `json:"vendor"`
	} `json:"product"`
	ProductVersion string `json:"product_version"`
}

type euvdVulnerability struct {
	ID               string        `json:"id"`
	Description      string        `json:"description"`
	DatePublished    string        `json:"datePublished"`
	DateUpdated      string        `json:"dateUpdated"`
	BaseScore        float64       `json:"baseScore"`
	BaseScoreVersion string        `json:"baseScoreVersion"`
	BaseScoreVector  string        `json:"baseScoreVector"`
	References       string        `json:"references"`
	Aliases          string        `json:"aliases"`
	Assigner         string        `json:"assigner"`
	EPSS             float64       `json:"epss"`
	Products         []euvdProduct `json:"enisaIdProduct"`
}

func (c *cveSync) fetchEUVDMapping(ctx context.Context, wanted map[string]bool) (map[string]string, string, error) {
	data, lastModified, err := c.fetchBytes(ctx, euvdMappingURL, 32<<20)
	if err != nil {
		return nil, "", err
	}
	reader := csv.NewReader(bytes.NewReader(data))
	reader.FieldsPerRecord = -1
	mapping := make(map[string]string)
	first := true
	for {
		record, readErr := reader.Read()
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, "", readErr
		}
		if first {
			first = false
			if len(record) >= 2 &&
				strings.EqualFold(strings.TrimSpace(record[0]), "euvd_id") {
				continue
			}
		}
		if len(record) < 2 {
			continue
		}
		euvdID := strings.TrimSpace(strings.TrimPrefix(record[0], "\ufeff"))
		cveID := strings.TrimSpace(record[1])
		if euvdID == "" || cveID == "" || !wanted[cveID] {
			continue
		}
		mapping[cveID] = euvdID
	}
	return mapping, lastModified, nil
}

func parseEUVDVulnerability(raw []byte, cveID string) (cveEnrichmentRecord, error) {
	var item euvdVulnerability
	if err := json.Unmarshal(raw, &item); err != nil {
		return cveEnrichmentRecord{}, err
	}
	if item.ID == "" {
		return cveEnrichmentRecord{}, fmt.Errorf("EUVD record has no ID")
	}
	score := item.BaseScore
	if score < 0 {
		score = 0
	}
	severity := ""
	if score > 0 {
		severity = cveSeverityFromScore(score)
	}
	rawAliases := splitLines(item.Aliases)
	aliases := make([]string, 0, len(rawAliases))
	for _, alias := range rawAliases {
		if alias == "" || strings.EqualFold(alias, cveID) {
			continue
		}
		aliases = append(aliases, alias)
	}
	var products []string
	for i := range item.Products {
		product := &item.Products[i]
		name := strings.TrimSpace(product.Product.Name)
		vendor := strings.TrimSpace(product.Product.Vendor.Name)
		if name == "" {
			continue
		}
		label := name
		if vendor != "" {
			label = vendor + "/" + name
		}
		if version := strings.TrimSpace(product.ProductVersion); version != "" {
			label += " " + version
		}
		products = append(products, label)
	}
	enrichment := map[string]any{"euvd_id": cveLimit(item.ID, 63)}
	if item.Assigner != "" {
		enrichment["euvd_assigner"] = cveLimit(item.Assigner, 127)
	}
	if item.BaseScoreVersion != "" {
		enrichment["euvd_cvss_version"] = cveLimit(item.BaseScoreVersion, 31)
	}
	if item.EPSS > 0 {
		enrichment["euvd_epss"] = item.EPSS
	}
	if products = dedupeStrings(products, 20); len(products) > 0 {
		enrichment["euvd_products"] = products
	}
	return cveEnrichmentRecord{
		CVEID:       cveID,
		Status:      "ok",
		Description: cveLimit(strings.TrimSpace(item.Description), 16000),
		Severity:    severity,
		CVSSScore:   score,
		CVSSVector:  cveLimit(strings.TrimSpace(item.BaseScoreVector), 255),
		Published:   normalizeHTTPDate(item.DatePublished),
		Modified:    normalizeHTTPDate(item.DateUpdated),
		Aliases:     dedupeStrings(aliases, 50),
		EUVDID:      cveLimit(item.ID, 63),
		References:  trustedReferences(splitLines(item.References)),
		Enrichment:  enrichment,
	}, nil
}

func (c *cveSync) syncEUVD(ctx context.Context) {
	started := time.Now()
	pending, err := c.pendingEnrichment(ctx, euvdSourceID,
		cveEnrichmentBatchLimit)
	if err != nil {
		errorText := err.Error()
		log.Printf("cve-sync: EUVD pending lookup failed: %s", errorText)
		_ = c.importMetaOnly(euvdSourceID, euvdSourceName, "euvd",
			euvdMappingURL, "error", errorText, "", time.Since(started))
		return
	}
	if len(pending) == 0 {
		c.importEnrichmentSource(euvdSourceID, euvdSourceName, "euvd",
			euvdMappingURL, "", nil, 0, 0, started)
		return
	}
	wanted := make(map[string]bool, len(pending))
	for _, cveID := range pending {
		wanted[cveID] = true
	}
	mapping, mappingModified, err := c.fetchEUVDMapping(ctx, wanted)
	if err != nil {
		errorText := err.Error()
		log.Printf("cve-sync: EUVD mapping fetch failed: %s", errorText)
		_ = c.importMetaOnly(euvdSourceID, euvdSourceName, "euvd",
			euvdMappingURL, "error", errorText, "", time.Since(started))
		return
	}
	var records []cveEnrichmentRecord
	processed := 0
	errorsCount := 0
	lastModified := mappingModified
	for _, cveID := range pending {
		euvdID := strings.TrimSpace(mapping[cveID])
		if euvdID == "" {
			records = append(records, cveEnrichmentRecord{
				CVEID: cveID, Status: "not_found",
			})
			processed++
			continue
		}
		rawURL := euvdLookupBaseURL + url.QueryEscape(euvdID)
		raw, modified, status, fetchErr := c.fetchOptionalBytes(ctx, rawURL,
			euvdLookupResponseLimit)
		if fetchErr != nil {
			log.Printf("cve-sync: EUVD fetch %s (%s) failed: %v", cveID,
				euvdID, fetchErr)
			errorsCount++
			continue
		}
		if modified != "" {
			lastModified = modified
		}
		if status == 404 {
			records = append(records, cveEnrichmentRecord{
				CVEID: cveID, Status: "not_found",
			})
			processed++
			continue
		}
		record, parseErr := parseEUVDVulnerability(raw, cveID)
		if parseErr != nil {
			log.Printf("cve-sync: EUVD parse %s (%s) failed: %v", cveID,
				euvdID, parseErr)
			errorsCount++
			continue
		}
		records = append(records, record)
		processed++
	}
	c.importEnrichmentSource(euvdSourceID, euvdSourceName, "euvd",
		euvdMappingURL, lastModified, records, processed, errorsCount,
		started)
}
