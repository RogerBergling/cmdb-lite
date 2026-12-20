package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strconv"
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
	Package           osvPackage `json:"package"`
	Ranges            []osvRange `json:"ranges"`
	EcosystemSpecific struct {
		Binaries map[string]string `json:"binaries"`
	} `json:"ecosystem_specific"`
}

type osvDatabaseSpecific struct {
	CWEIDs         []string `json:"cwe_ids"`
	Severity       string   `json:"severity"`
	GitHubReviewed bool     `json:"github_reviewed"`
	NvdPublishedAt string   `json:"nvd_published_at"`
}

type osvRecord struct {
	ID               string              `json:"id"`
	Aliases          []string            `json:"aliases"`
	Related          []string            `json:"related"`
	Summary          string              `json:"summary"`
	Details          string              `json:"details"`
	Upstream         []string            `json:"upstream"`
	Severity         []osvSeverity       `json:"severity"`
	Published        string              `json:"published"`
	Modified         string              `json:"modified"`
	References       []osvReference      `json:"references"`
	Affected         []osvAffected       `json:"affected"`
	DatabaseSpecific osvDatabaseSpecific `json:"database_specific"`
}

type osvInstalledApp struct {
	AgentID       string
	AppKey        string
	Name          string
	Version       string
	PackageSource string
	SourcePackage string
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
	for _, item := range record.Related {
		add(item)
	}
	for _, item := range record.Aliases {
		add(item)
	}
	if strings.HasPrefix(record.ID, "CVE-") {
		add(record.ID)
	}
	return result
}

func osvRecordScore(record *osvRecord) (float64, string, string) {
	score := 0.0
	vector := ""
	for _, severity := range record.Severity {
		if strings.HasPrefix(strings.ToUpper(severity.Type), "CVSS_V3") {
			vector = cveLimit(severity.Score, 255)
			score = cvssV3Score(vector)
			break
		}
		if strings.HasPrefix(strings.ToUpper(severity.Type), "CVSS_V4") &&
			vector == "" {
			vector = cveLimit(severity.Score, 255)
		}
	}
	label := record.DatabaseSpecific.Severity
	if label == "" && score > 0 {
		label = cveSeverityFromScore(score)
	}
	return score, vector, normalizeSeverity(label, score)
}

func osvRecordReferences(record *osvRecord) []cveReference {
	seen := make(map[string]bool)
	refs := make([]cveReference, 0, 16)
	for i := range record.References {
		ref := &record.References[i]
		url := strings.TrimSpace(ref.URL)
		if url == "" || seen[url] || len(refs) >= 50 || !cveTrustedURL(url) {
			continue
		}
		seen[url] = true
		kind := strings.ToUpper(strings.TrimSpace(ref.Type))
		if kind == "" {
			kind = "REFERENCE"
		}
		refs = append(refs, cveReference{Type: cveLimit(kind, 63), URL: cveLimit(url, 1024)})
	}
	return refs
}

func osvEcosystemMatches(ecosystem, major string) bool {
	prefix := "Red Hat:enterprise_linux:" + major
	return strings.HasPrefix(ecosystem, prefix)
}

func osvVersionAffected(version string, events []map[string]string) (bool, string) {
	return osvVersionAffectedFor("rpm", version, events)
}

func osvVersionAffectedFor(packageSource, version string,
	events []map[string]string) (bool, string) {
	affected := false
	bestFixed := ""
	for _, event := range events {
		if value, ok := event["introduced"]; ok {
			if value == "0" ||
				compareOSVPackageVersion(packageSource, version, value) >= 0 {
				affected = true
			}
		}
		if value, ok := event["fixed"]; ok {
			if compareOSVPackageVersion(packageSource, version, value) >= 0 {
				affected = false
			} else if bestFixed == "" ||
				compareOSVPackageVersion(packageSource, value, bestFixed) < 0 {
				bestFixed = value
			}
		}
		if value, ok := event["last_affected"]; ok {
			if compareOSVPackageVersion(packageSource, version, value) > 0 {
				affected = false
			}
		}
	}
	return affected, bestFixed
}

const (
	cveAlpineOSVURL    = "https://osv-vulnerabilities.storage.googleapis.com/Alpine/all.zip"
	cveAlmaLinuxOSVURL = "https://osv-vulnerabilities.storage.googleapis.com/AlmaLinux/all.zip"
	cveRockyOSVURL     = "https://osv-vulnerabilities.storage.googleapis.com/Rocky%20Linux/all.zip"
	cveSUSEOSVURL      = "https://osv-vulnerabilities.storage.googleapis.com/SUSE/all.zip"
	cveOpenSUSEOSVURL  = "https://osv-vulnerabilities.storage.googleapis.com/openSUSE/all.zip"
)

var suseSPPattern = regexp.MustCompile(`(?i)\bSP\s*([0-9]+)\b`)

func cveVersionParts(version string) (string, string) {
	version = strings.TrimSpace(version)
	if version == "" {
		return "", ""
	}
	parts := strings.Split(version, ".")
	major := strings.TrimSpace(parts[0])
	minor := ""
	if len(parts) > 1 {
		minor = strings.TrimSpace(parts[1])
	}
	for i := 0; i < len(major); i++ {
		if major[i] < '0' || major[i] > '9' {
			return "", ""
		}
	}
	if major == "" {
		return "", ""
	}
	for i := 0; i < len(minor); i++ {
		if minor[i] < '0' || minor[i] > '9' {
			minor = minor[:i]
			break
		}
	}
	return major, minor
}

func detectOSVExtraTarget(name, version string, agent *cveAgent) *cveTarget {
	if !hasSourceApps(agent, "rpm") {
		return nil
	}
	if strings.Contains(name, "almalinux") {
		major, _ := cveVersionParts(version)
		if major == "" {
			return nil
		}
		return &cveTarget{
			SourceID: "almalinux:" + major,
			Name:     "AlmaLinux " + major + " (OSV)",
			Kind:     "almalinux",
			URL:      cveAlmaLinuxOSVURL,
			Major:    major,
		}
	}
	if strings.Contains(name, "rocky") {
		major, _ := cveVersionParts(version)
		if major == "" {
			return nil
		}
		return &cveTarget{
			SourceID: "rocky:" + major,
			Name:     "Rocky Linux " + major + " (OSV)",
			Kind:     "rocky",
			URL:      cveRockyOSVURL,
			Major:    major,
		}
	}
	if strings.Contains(name, "opensuse") {
		if strings.Contains(name, "tumbleweed") {
			return &cveTarget{
				SourceID: "opensuse:tumbleweed",
				Name:     "openSUSE Tumbleweed (OSV)",
				Kind:     "opensuse",
				URL:      cveOpenSUSEOSVURL,
				Major:    "openSUSE:Tumbleweed",
			}
		}
		major, minor := cveVersionParts(version)
		if major == "" || minor == "" {
			return nil
		}
		target := "openSUSE:Leap " + major + "." + minor
		return &cveTarget{
			SourceID: "opensuse:" + major + "." + minor,
			Name:     "openSUSE Leap " + major + "." + minor + " (OSV)",
			Kind:     "opensuse",
			URL:      cveOpenSUSEOSVURL,
			Major:    target,
		}
	}
	if (strings.Contains(name, "suse") && strings.Contains(name, "enterprise")) ||
		strings.HasPrefix(name, "sles") || strings.HasPrefix(name, "sle ") {
		major, minor := cveVersionParts(version)
		if major == "" {
			return nil
		}
		sp := minor
		if match := suseSPPattern.FindStringSubmatch(agent.OSName); len(match) == 2 {
			sp = match[1]
		}
		product := "Linux Enterprise Server"
		if strings.Contains(name, "desktop") {
			product = "Linux Enterprise Desktop"
		}
		target := "SUSE:" + product + " " + major
		sourceID := "suse:" + major
		label := major
		if sp != "" {
			spValue, err := strconv.Atoi(sp)
			if err != nil {
				return nil
			}
			target += " SP" + strconv.Itoa(spValue)
			sourceID = "suse:" + major + "." + strconv.Itoa(spValue)
			label = major + "." + strconv.Itoa(spValue)
		}
		return &cveTarget{
			SourceID: sourceID,
			Name:     "SUSE Linux Enterprise " + label + " (OSV)",
			Kind:     "suse",
			URL:      cveSUSEOSVURL,
			Major:    target,
		}
	}
	return nil
}

func osvTargetSettings(kind, major string) (osvEcosystemMatcher, string, bool) {
	switch kind {
	case "osvlang":
		return func(ecosystem string) bool {
			return strings.EqualFold(ecosystem, major)
		}, major + " OSV", false
	case "alpine":
		return func(ecosystem string) bool { return ecosystem == major },
			"Alpine OSV", false
	case "almalinux":
		target := "AlmaLinux:" + major
		return func(ecosystem string) bool { return ecosystem == target },
			"AlmaLinux OSV", false
	case "rocky":
		target := "Rocky Linux:" + major
		return func(ecosystem string) bool { return ecosystem == target },
			"Rocky Linux OSV", false
	case "suse":
		return func(ecosystem string) bool {
			return ecosystem == major || strings.HasPrefix(ecosystem, major+"-")
		}, "SUSE OSV", true
	case "opensuse":
		return func(ecosystem string) bool { return ecosystem == major },
			"openSUSE OSV", true
	default:
		return func(string) bool { return false }, "OSV", false
	}
}

type osvEcosystemMatcher func(ecosystem string) bool

func osvMatchAgents(archive []byte, sourceID, major string, agents []cveAgent,
	advisories map[string]*cveAdvisory, matches map[string]*cveMatch, order *[]string) error {
	return osvMatchArchive(archive, sourceID, agents, advisories, matches, order,
		func(ecosystem string) bool { return osvEcosystemMatches(ecosystem, major) },
		"Red Hat OSV", false)
}

func osvMatchArchive(archive []byte, sourceID string, agents []cveAgent,
	advisories map[string]*cveAdvisory, matches map[string]*cveMatch,
	order *[]string, matcher osvEcosystemMatcher, label string,
	useBinaries bool) error {
	appsByPackage := make(map[string][]osvInstalledApp)
	for i := range agents {
		agent := &agents[i]
		for j := range agent.Apps {
			app := &agent.Apps[j]
			source := strings.ToLower(strings.TrimSpace(app.Source))
			if !isOSVSupportedSource(source) {
				continue
			}
			installed := osvInstalledApp{
				AgentID:       agent.ID,
				AppKey:        app.Key,
				Name:          app.Name,
				Version:       app.Version,
				PackageSource: source,
				SourcePackage: strings.TrimSpace(app.SourcePackage),
			}
			nameKey := osvPackageKey(source, app.Name)
			appsByPackage[nameKey] = append(appsByPackage[nameKey], installed)
			if installed.SourcePackage != "" {
				sourceKey := osvPackageKey(source, installed.SourcePackage)
				if sourceKey != nameKey {
					appsByPackage[sourceKey] = append(appsByPackage[sourceKey], installed)
				}
			}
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
			if !matcher(affected.Package.Ecosystem) {
				continue
			}
			pkgSource := osvSourceForEcosystem(affected.Package.Ecosystem)
			if useBinaries && len(affected.EcosystemSpecific.Binaries) > 0 {
				found := false
				for name := range affected.EcosystemSpecific.Binaries {
					key := osvPackageKey(pkgSource, name)
					if len(appsByPackage[key]) > 0 {
						found = true
						break
					}
				}
				if !found {
					continue
				}
			} else if len(appsByPackage[osvPackageKey(pkgSource,
				affected.Package.Name)]) == 0 {
				continue
			}
			affectedPackages = append(affectedPackages, affected)
		}
		if len(affectedPackages) == 0 {
			continue
		}
		score, vector, severity := osvRecordScore(&record)
		refs := osvRecordReferences(&record)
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
				pkgSource := osvSourceForEcosystem(affected.Package.Ecosystem)
				if useBinaries && len(affected.EcosystemSpecific.Binaries) > 0 {
					for binaryName, fixedVersion := range affected.EcosystemSpecific.Binaries {
						installedApps := appsByPackage[osvPackageKey(pkgSource, binaryName)]
						for _, app := range installedApps {
							if compareOSVPackageVersion(app.PackageSource, app.Version, fixedVersion) >= 0 {
								continue
							}
							evidence := fmt.Sprintf(
								"%s %s: installed %s < fixed %s",
								label, record.ID, app.Version, fixedVersion)
							key := cveID + "\x00" + app.AgentID + "\x00" + app.AppKey
							if existing, ok := matches[key]; ok {
								if existing.FixedVersion == "" ||
									compareOSVPackageVersion(app.PackageSource, fixedVersion, existing.FixedVersion) < 0 {
									existing.FixedVersion = fixedVersion
									existing.Evidence = cveLimit(evidence, 1023)
									existing.Confidence = "high"
									existing.VendorStatus = fixedVendorStatus(fixedVersion)
									existing.VendorStatusSource = sourceID
								}
								continue
							}
							match := &cveMatch{
								CVEID:              cveID,
								AgentID:            app.AgentID,
								AppKey:             app.AppKey,
								PackageName:        app.Name,
								PackageVersion:     app.Version,
								PackageSource:      app.PackageSource,
								FixedVersion:       fixedVersion,
								Confidence:         "high",
								Evidence:           cveLimit(evidence, 1023),
								SourceID:           sourceID,
								VendorStatus:       fixedVendorStatus(fixedVersion),
								VendorStatusSource: sourceID,
							}
							matches[key] = match
							*order = append(*order, key)
						}
					}
					continue
				}
				installedApps := appsByPackage[osvPackageKey(pkgSource,
					affected.Package.Name)]
				for _, app := range installedApps {
					matched := false
					fixed := ""
					for _, versionRange := range affected.Ranges {
						rangeType := strings.ToUpper(strings.TrimSpace(versionRange.Type))
						if rangeType != "" && rangeType != "ECOSYSTEM" &&
							rangeType != "SEMVER" {
							continue
						}
						rangeAffected, rangeFixed := osvVersionAffectedFor(app.PackageSource,
							app.Version, versionRange.Events)
						if !rangeAffected {
							continue
						}
						matched = true
						if rangeFixed != "" &&
							(fixed == "" ||
								compareOSVPackageVersion(app.PackageSource, rangeFixed, fixed) < 0) {
							fixed = rangeFixed
						}
					}
					if !matched {
						continue
					}
					evidence := fmt.Sprintf("%s %s: package %s %s has no fixed version",
						label, record.ID, app.Name, app.Version)
					confidence := "medium"
					if fixed != "" {
						evidence = fmt.Sprintf("%s %s: installed %s < fixed %s",
							label, record.ID, app.Version, fixed)
						confidence = "high"
					}
					key := cveID + "\x00" + app.AgentID + "\x00" + app.AppKey
					if existing, ok := matches[key]; ok {
						if fixed != "" &&
							(existing.FixedVersion == "" ||
								compareOSVPackageVersion(app.PackageSource, fixed,
									existing.FixedVersion) < 0) {
							existing.FixedVersion = fixed
							existing.Evidence = evidence
							existing.Confidence = confidence
							existing.VendorStatus = fixedVendorStatus(fixed)
							existing.VendorStatusSource = sourceID
						}
						continue
					}
					match := &cveMatch{
						CVEID:              cveID,
						AgentID:            app.AgentID,
						AppKey:             app.AppKey,
						PackageName:        app.Name,
						PackageVersion:     app.Version,
						PackageSource:      app.PackageSource,
						FixedVersion:       fixed,
						Confidence:         confidence,
						Evidence:           cveLimit(evidence, 1023),
						SourceID:           sourceID,
						VendorStatus:       fixedVendorStatus(fixed),
						VendorStatusSource: sourceID,
					}
					matches[key] = match
					*order = append(*order, key)
				}
			}
		}
	}
	return nil
}
