package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvRange struct {
	Type   string              `json:"type"`
	Events []map[string]string `json:"events"`
}

type osvAffected struct {
	Package osvPackage `json:"package"`
	Ranges  []osvRange `json:"ranges"`
}

type osvRecord struct {
	ID         string         `json:"id"`
	Summary    string         `json:"summary"`
	Details    string         `json:"details"`
	Upstream   []string       `json:"upstream"`
	Severity   []osvSeverity  `json:"severity"`
	Published  string         `json:"published"`
	Modified   string         `json:"modified"`
	References []osvReference `json:"references"`
	Affected   []osvAffected  `json:"affected"`
}

type osvInstalledApp struct {
	AgentID string
	AppKey  string
	Name    string
	Version string
}

func osvCVEList(record *osvRecord) []string {
	seen := make(map[string]bool)
	var result []string
	add := func(value string) {
		for _, id := range cveIDPattern.FindAllString(value, -1) {
			if !seen[id] {
				seen[id] = true
				result = append(result, id)
			}
		}
	}
	for _, item := range record.Upstream {
		add(item)
	}
	if strings.HasPrefix(record.ID, "CVE-") {
		add(record.ID)
	}
	return result
}

func osvEcosystemMatches(ecosystem, major string) bool {
	prefix := "Red Hat:enterprise_linux:" + major
	return strings.HasPrefix(ecosystem, prefix)
}

func osvVersionAffected(version string, events []map[string]string) (bool, string) {
	affected := false
	bestFixed := ""
	for _, event := range events {
		if value, ok := event["introduced"]; ok {
			if value == "0" || compareRPMVersion(version, value) >= 0 {
				affected = true
			}
		}
		if value, ok := event["fixed"]; ok {
			if compareRPMVersion(version, value) >= 0 {
				affected = false
			} else if bestFixed == "" || compareRPMVersion(value, bestFixed) < 0 {
				bestFixed = value
			}
		}
		if value, ok := event["last_affected"]; ok {
			if compareRPMVersion(version, value) > 0 {
				affected = false
			}
		}
	}
	return affected, bestFixed
}

func osvMatchAgents(archive []byte, sourceID, major string, agents []cveAgent,
	advisories map[string]*cveAdvisory, matches map[string]*cveMatch, order *[]string) error {
	appsByPackage := make(map[string][]osvInstalledApp)
	for i := range agents {
		agent := &agents[i]
		for j := range agent.Apps {
			app := &agent.Apps[j]
			if !strings.EqualFold(app.Source, "rpm") {
				continue
			}
			appsByPackage[app.Name] = append(appsByPackage[app.Name], osvInstalledApp{
				AgentID: agent.ID,
				AppKey:  app.Key,
				Name:    app.Name,
				Version: app.Version,
			})
		}
	}
	if len(appsByPackage) == 0 {
		return nil
	}
	reader, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return err
	}
	for _, file := range reader.File {
		if file.FileInfo().IsDir() || !strings.HasSuffix(file.Name, ".json") {
			continue
		}
		entry, err := file.Open()
		if err != nil {
			return err
		}
		raw, readErr := io.ReadAll(io.LimitReader(entry, 16<<20))
		entry.Close()
		if readErr != nil {
			return readErr
		}
		var record osvRecord
		if err := json.Unmarshal(raw, &record); err != nil {
			continue
		}
		cves := osvCVEList(&record)
		if len(cves) == 0 {
			continue
		}
		affectedPackages := make([]osvAffected, 0, len(record.Affected))
		for _, affected := range record.Affected {
			if !osvEcosystemMatches(affected.Package.Ecosystem, major) {
				continue
			}
			if len(appsByPackage[affected.Package.Name]) == 0 {
				continue
			}
			affectedPackages = append(affectedPackages, affected)
		}
		if len(affectedPackages) == 0 {
			continue
		}
		score := 0.0
		vector := ""
		for _, severity := range record.Severity {
			if strings.HasPrefix(strings.ToUpper(severity.Type), "CVSS_V3") {
				vector = severity.Score
				score = cvssV3Score(vector)
				break
			}
		}
		severity := normalizeSeverity("", score)
		refs := make([]cveReference, 0, len(record.References))
		for _, ref := range record.References {
			if cveTrustedURL(ref.URL) && len(refs) < 50 {
				refs = append(refs, cveReference{Type: strings.ToUpper(ref.Type), URL: ref.URL})
			}
		}
		for _, cveID := range cves {
			advisory := &cveAdvisory{
				CVEID:       cveID,
				Title:       cveLimit(record.Summary, 500),
				Description: cveLimit(record.Details, 16000),
				Severity:    severity,
				CVSSScore:   score,
				CVSSVector:  cveLimit(vector, 255),
				Published:   cveLimit(record.Published, 31),
				Modified:    cveLimit(record.Modified, 31),
				References:  refs,
				SourceID:    sourceID,
			}
			if advisory.Title == "" {
				advisory.Title = cveID
			}
			if advisory.Description == "" {
				advisory.Description = advisory.Title
			}
			mergeCVEAdvisory(advisories, advisory)
			for _, affected := range affectedPackages {
				installedApps := appsByPackage[affected.Package.Name]
				for _, app := range installedApps {
					matched := false
					fixed := ""
					for _, versionRange := range affected.Ranges {
						rangeAffected, rangeFixed := osvVersionAffected(app.Version, versionRange.Events)
						if !rangeAffected {
							continue
						}
						matched = true
						if rangeFixed != "" &&
							(fixed == "" || compareRPMVersion(rangeFixed, fixed) < 0) {
							fixed = rangeFixed
						}
					}
					if !matched {
						continue
					}
					evidence := fmt.Sprintf("Red Hat OSV %s: package %s %s has no fixed version",
						record.ID, app.Name, app.Version)
					confidence := "medium"
					if fixed != "" {
						evidence = fmt.Sprintf("Red Hat OSV %s: installed %s < fixed %s",
							record.ID, app.Version, fixed)
						confidence = "high"
					}
					key := cveID + "\x00" + app.AgentID + "\x00" + app.AppKey
					if existing, ok := matches[key]; ok {
						if existing.FixedVersion == "" && fixed != "" {
							existing.FixedVersion = fixed
							existing.Evidence = evidence
							existing.Confidence = confidence
						}
						continue
					}
					match := &cveMatch{
						CVEID:          cveID,
						AgentID:        app.AgentID,
						AppKey:         app.AppKey,
						PackageName:    app.Name,
						PackageVersion: app.Version,
						PackageSource:  "rpm",
						FixedVersion:   fixed,
						Confidence:     confidence,
						Evidence:       cveLimit(evidence, 1023),
						SourceID:       sourceID,
					}
					matches[key] = match
					*order = append(*order, key)
				}
			}
		}
	}
	return nil
}
