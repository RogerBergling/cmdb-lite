package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

const (
	cveKaliSourceID     = "kali:rolling"
	cveKaliDebianSuite  = "forky"
	cveDebianTrackerURL = "https://security-tracker.debian.org/tracker/data/json"
)

type debianTrackerRelease struct {
	Status       string `json:"status"`
	FixedVersion string `json:"fixed_version"`
	Urgency      string `json:"urgency"`
}

type debianTrackerCVE struct {
	Description string                          `json:"description"`
	Releases    map[string]debianTrackerRelease `json:"releases"`
}

type kaliInstalledApp struct {
	AgentID       string
	AppKey        string
	SourcePackage string
	Version       string
}

func kaliSourcePackages(agents []cveAgent) map[string][]kaliInstalledApp {
	result := make(map[string][]kaliInstalledApp)
	for i := range agents {
		agent := &agents[i]
		for j := range agent.Apps {
			app := &agent.Apps[j]
			if !strings.EqualFold(app.Source, "deb") {
				continue
			}
			sourcePackage := strings.TrimSpace(app.SourcePackage)
			if sourcePackage == "" {
				sourcePackage = app.Name
			}
			sourceVersion := strings.TrimSpace(app.SourceVersion)
			if sourceVersion == "" {
				sourceVersion = app.Version
			}
			if sourcePackage == "" || sourceVersion == "" {
				continue
			}
			result[sourcePackage] = append(result[sourcePackage],
				kaliInstalledApp{
					AgentID:       agent.ID,
					AppKey:        app.Key,
					SourcePackage: sourcePackage,
					Version:       sourceVersion,
				})
		}
	}
	return result
}

func kaliAdvisory(cveID string, record *debianTrackerCVE,
	release *debianTrackerRelease) *cveAdvisory {
	description := strings.TrimSpace(record.Description)
	if description == "" {
		description = cveID
	}
	severity := normalizeSeverity(release.Urgency, 0)
	return &cveAdvisory{
		CVEID:       cveID,
		Title:       cveID + " on Kali Linux (Debian testing/" + cveKaliDebianSuite + " tracker)",
		Description: cveLimit(description, 16000),
		Severity:    severity,
		References: []cveReference{{
			Type: "ADVISORY",
			URL:  "https://security-tracker.debian.org/tracker/" + cveID,
		}},
	}
}

func kaliMatchTrackerJSON(data []byte, agents []cveAgent,
	advisories map[string]*cveAdvisory, matches map[string]*cveMatch,
	order *[]string) error {
	wanted := kaliSourcePackages(agents)
	if len(wanted) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return fmt.Errorf("Debian tracker JSON is not an object")
	}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		packageName, ok := token.(string)
		if !ok {
			return fmt.Errorf("Debian tracker package key is invalid")
		}
		apps := wanted[packageName]
		if len(apps) == 0 {
			var discard json.RawMessage
			if err := decoder.Decode(&discard); err != nil {
				return err
			}
			continue
		}
		var cves map[string]debianTrackerCVE
		if err := decoder.Decode(&cves); err != nil {
			return err
		}
		for cveID := range cves {
			if cveID == "" || cveIDPattern.FindString(cveID) != cveID {
				continue
			}
			record := cves[cveID]
			release, ok := record.Releases[cveKaliDebianSuite]
			if !ok {
				continue
			}
			status := strings.ToLower(strings.TrimSpace(release.Status))
			fixed := strings.TrimSpace(release.FixedVersion)
			if status == "resolved" && (fixed == "" || fixed == "0") {
				continue
			}
			if status != "resolved" && status != "open" {
				continue
			}
			if status == "resolved" && fixed == "" {
				continue
			}
			var advisory *cveAdvisory
			for _, app := range apps {
				if status == "resolved" &&
					compareDebianVersion(app.Version, fixed) >= 0 {
					continue
				}
				if advisory == nil {
					advisory = kaliAdvisory(cveID, &record, &release)
				}
				confidence := "high"
				evidence := fmt.Sprintf(
					"Debian security tracker (Kali / %s): installed %s < fixed %s",
					cveKaliDebianSuite, app.Version, fixed)
				if status == "open" {
					confidence = "medium"
					fixed = ""
					evidence = fmt.Sprintf(
						"Debian security tracker (Kali / %s): package %s %s is open with no fixed version",
						cveKaliDebianSuite, packageName, app.Version)
				}
				key := cveID + "\x00" + app.AgentID + "\x00" + app.AppKey
				if existing, ok := matches[key]; ok {
					if existing.FixedVersion == "" && fixed != "" {
						existing.FixedVersion = fixed
						existing.Evidence = cveLimit(evidence, 1023)
						existing.Confidence = confidence
						existing.VendorStatus = fixedVendorStatus(fixed)
						existing.VendorStatusSource = cveKaliSourceID
					}
					continue
				}
				match := &cveMatch{
					CVEID:              cveID,
					AgentID:            app.AgentID,
					AppKey:             app.AppKey,
					PackageName:        packageName,
					PackageVersion:     app.Version,
					PackageSource:      "deb",
					SourcePackage:      app.SourcePackage,
					FixedVersion:       fixed,
					Confidence:         confidence,
					Evidence:           cveLimit(evidence, 1023),
					SourceID:           cveKaliSourceID,
					VendorStatus:       fixedVendorStatus(fixed),
					VendorStatusSource: cveKaliSourceID,
				}
				matches[key] = match
				*order = append(*order, key)
			}
			if advisory != nil {
				mergeCVEAdvisory(advisories, advisory)
			}
		}
	}
	_, err = decoder.Token()
	if err != nil {
		return err
	}
	return nil
}

func (c *cveSync) fetchKali(ctx context.Context, agents []cveAgent,
	advisories map[string]*cveAdvisory, matches map[string]*cveMatch,
	order *[]string) (string, string, error) {
	data, lastModified, err := c.fetchBytes(ctx, cveDebianTrackerURL, 160<<20)
	if err != nil {
		return "", "", err
	}
	if err := kaliMatchTrackerJSON(data, agents, advisories, matches,
		order); err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(data)
	return lastModified, hex.EncodeToString(sum[:]), nil
}
