package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"

	"github.com/klauspost/compress/zstd"
)

type fedoraRepomdData struct {
	Type     string `xml:"type,attr"`
	Location struct {
		Href string `xml:"href,attr"`
	} `xml:"location"`
}

type fedoraRepomd struct {
	Data []fedoraRepomdData `xml:"data"`
}

type fedoraReference struct {
	Type  string `xml:"type,attr"`
	ID    string `xml:"id,attr"`
	Href  string `xml:"href,attr"`
	Title string `xml:"title,attr"`
}

type fedoraPackage struct {
	Name    string `xml:"name,attr"`
	Version string `xml:"version,attr"`
	Release string `xml:"release,attr"`
	Epoch   string `xml:"epoch,attr"`
	Arch    string `xml:"arch,attr"`
}

type fedoraCollection struct {
	Packages []fedoraPackage `xml:"package"`
}

type fedoraUpdate struct {
	Type   string `xml:"type,attr"`
	Status string `xml:"status,attr"`
	ID     string `xml:"id"`
	Title  string `xml:"title"`
	Issued struct {
		Date string `xml:"date,attr"`
	} `xml:"issued"`
	Updated struct {
		Date string `xml:"date,attr"`
	} `xml:"updated"`
	Severity    string             `xml:"severity"`
	Summary     string             `xml:"summary"`
	Description string             `xml:"description"`
	References  []fedoraReference  `xml:"references>reference"`
	Collections []fedoraCollection `xml:"pkglist>collection"`
}

type fedoraInstalledApp struct {
	AgentID string
	AppKey  string
	Version string
}

var fedoraCVEIDPattern = cveIDPattern

func fedoraDate(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if len(value) == 19 && value[10] == ' ' {
		return value[:10] + "T" + value[11:] + "Z"
	}
	return cveLimit(value, 31)
}

func fedoraExtractCVEs(update *fedoraUpdate) []string {
	seen := make(map[string]bool)
	var result []string
	add := func(value string) {
		for _, id := range fedoraCVEIDPattern.FindAllString(value, -1) {
			if !seen[id] {
				seen[id] = true
				result = append(result, id)
			}
		}
	}
	add(update.Title)
	add(update.Summary)
	add(update.Description)
	for i := range update.References {
		ref := &update.References[i]
		add(ref.Title)
		add(ref.ID)
	}
	sort.Strings(result)
	return result
}

func fedoraFixedVersion(pkg *fedoraPackage) string {
	version := strings.TrimSpace(pkg.Version)
	if release := strings.TrimSpace(pkg.Release); release != "" {
		version += "-" + release
	}
	epoch := strings.TrimSpace(pkg.Epoch)
	if epoch != "" && epoch != "0" && epoch != "(none)" {
		version = epoch + ":" + version
	}
	return version
}

func fedoraAdvisoryFor(update *fedoraUpdate, cveID string) *cveAdvisory {
	description := strings.TrimSpace(update.Description)
	if description == "" {
		description = strings.TrimSpace(update.Summary)
	}
	if description == "" {
		description = strings.TrimSpace(update.Title)
	}
	title := strings.TrimSpace(update.Title)
	if title == "" {
		title = strings.TrimSpace(update.Summary)
	}
	if title == "" {
		title = cveID
	}
	refs := make([]cveReference, 0, 16)
	seen := make(map[string]bool)
	addRef := func(kind, rawURL string) {
		rawURL = strings.TrimSpace(rawURL)
		if rawURL == "" || seen[rawURL] || len(refs) >= 50 ||
			!cveTrustedURL(rawURL) {
			return
		}
		seen[rawURL] = true
		kind = strings.ToUpper(strings.TrimSpace(kind))
		if kind == "" {
			kind = "REFERENCE"
		}
		refs = append(refs, cveReference{
			Type: cveLimit(kind, 63),
			URL:  cveLimit(rawURL, 1024),
		})
	}
	if update.ID != "" {
		addRef("ADVISORY", "https://bodhi.fedoraproject.org/updates/"+update.ID)
	}
	for i := range update.References {
		addRef(update.References[i].Type, update.References[i].Href)
	}
	return &cveAdvisory{
		CVEID:       cveID,
		Title:       cveLimit(title, 500),
		Description: cveLimit(description, 16000),
		Severity:    normalizeSeverity(update.Severity, 0),
		Published:   fedoraDate(update.Issued.Date),
		Modified:    fedoraDate(update.Updated.Date),
		References:  refs,
	}
}

func fedoraMatchUpdateInfo(reader io.Reader, sourceID string, agents []cveAgent,
	advisories map[string]*cveAdvisory, matches map[string]*cveMatch,
	order *[]string) error {
	appsByPackage := make(map[string][]fedoraInstalledApp)
	for i := range agents {
		agent := &agents[i]
		for j := range agent.Apps {
			app := &agent.Apps[j]
			if !strings.EqualFold(app.Source, "rpm") {
				continue
			}
			appsByPackage[app.Name] = append(appsByPackage[app.Name],
				fedoraInstalledApp{
					AgentID: agent.ID,
					AppKey:  app.Key,
					Version: app.Version,
				})
		}
	}
	if len(appsByPackage) == 0 {
		return nil
	}
	decoder := xml.NewDecoder(reader)
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		start, ok := token.(xml.StartElement)
		if !ok || start.Name.Local != "update" {
			continue
		}
		var update fedoraUpdate
		if err := decoder.DecodeElement(&update, &start); err != nil {
			return err
		}
		if !strings.EqualFold(strings.TrimSpace(update.Type), "security") ||
			update.ID == "" {
			continue
		}
		if status := strings.ToLower(strings.TrimSpace(update.Status)); status != "" &&
			status != "stable" {
			continue
		}
		cves := fedoraExtractCVEs(&update)
		if len(cves) == 0 {
			continue
		}
		fixedByPackage := make(map[string]string)
		for i := range update.Collections {
			for j := range update.Collections[i].Packages {
				pkg := &update.Collections[i].Packages[j]
				arch := strings.ToLower(strings.TrimSpace(pkg.Arch))
				if arch == "src" || arch == "nosrc" {
					continue
				}
				if len(appsByPackage[pkg.Name]) == 0 {
					continue
				}
				fixed := fedoraFixedVersion(pkg)
				if fixed == "" {
					continue
				}
				if existing, ok := fixedByPackage[pkg.Name]; !ok ||
					compareRPMVersion(fixed, existing) < 0 {
					fixedByPackage[pkg.Name] = fixed
				}
			}
		}
		if len(fixedByPackage) == 0 {
			continue
		}
		for _, cveID := range cves {
			var advisory *cveAdvisory
			for packageName, fixed := range fixedByPackage {
				for _, app := range appsByPackage[packageName] {
					if compareRPMVersion(app.Version, fixed) >= 0 {
						continue
					}
					if advisory == nil {
						advisory = fedoraAdvisoryFor(&update, cveID)
					}
					evidence := fmt.Sprintf(
						"Fedora updateinfo %s: installed %s < fixed %s",
						update.ID, app.Version, fixed)
					key := cveID + "\x00" + app.AgentID + "\x00" + app.AppKey
					if existing, ok := matches[key]; ok {
						if fixed != "" &&
							(existing.FixedVersion == "" ||
								compareRPMVersion(fixed, existing.FixedVersion) < 0) {
							existing.FixedVersion = fixed
							existing.Evidence = cveLimit(evidence, 1023)
							existing.Confidence = "high"
							existing.VendorStatus = fixedVendorStatus(fixed)
							existing.VendorStatusSource = sourceID
						}
						continue
					}
					match := &cveMatch{
						CVEID:              cveID,
						AgentID:            app.AgentID,
						AppKey:             app.AppKey,
						PackageName:        packageName,
						PackageVersion:     app.Version,
						PackageSource:      "rpm",
						FixedVersion:       fixed,
						Confidence:         "high",
						Evidence:           cveLimit(evidence, 1023),
						SourceID:           sourceID,
						VendorStatus:       fixedVendorStatus(fixed),
						VendorStatusSource: sourceID,
					}
					matches[key] = match
					*order = append(*order, key)
				}
			}
			if advisory != nil {
				mergeCVEAdvisory(advisories, advisory)
			}
		}
	}
}

func resolveFedoraUpdateInfoURL(repoURL, href string) (string, error) {
	base, err := url.Parse(repoURL)
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(base.Scheme, "https") {
		return "", fmt.Errorf("Fedora repomd URL must use HTTPS")
	}
	dir := base.Path
	if idx := strings.LastIndex(dir, "/"); idx >= 0 {
		dir = dir[:idx]
	}
	if strings.HasSuffix(dir, "/repodata") {
		dir = dir[:len(dir)-len("/repodata")]
	}
	base.Path = strings.TrimRight(dir, "/") + "/"
	base.RawPath = ""
	base.RawQuery = ""
	base.Fragment = ""
	ref, err := url.Parse(href)
	if err != nil {
		return "", err
	}
	resolved := base.ResolveReference(ref)
	if !strings.EqualFold(resolved.Scheme, "https") {
		return "", fmt.Errorf("Fedora updateinfo URL must use HTTPS")
	}
	return resolved.String(), nil
}

func (c *cveSync) fetchFedora(ctx context.Context, target *cveTarget,
	agents []cveAgent, advisories map[string]*cveAdvisory,
	matches map[string]*cveMatch, order *[]string) (string, string, string, error) {
	repomdBytes, repomdModified, err := c.fetchBytes(ctx, target.URL, 1<<20)
	if err != nil {
		return "", "", "", err
	}
	var repomd fedoraRepomd
	if err := xml.Unmarshal(repomdBytes, &repomd); err != nil {
		return "", "", "", err
	}
	href := ""
	for i := range repomd.Data {
		if repomd.Data[i].Type == "updateinfo" {
			href = repomd.Data[i].Location.Href
			break
		}
	}
	if href == "" {
		return "", "", "", fmt.Errorf("Fedora repomd has no updateinfo entry")
	}
	updateInfoURL, err := resolveFedoraUpdateInfoURL(target.URL, href)
	if err != nil {
		return "", "", "", err
	}
	compressed, modified, err := c.fetchBytes(ctx, updateInfoURL, 64<<20)
	if err != nil {
		return "", "", "", err
	}
	if modified == "" {
		modified = repomdModified
	}
	zr, err := zstd.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return "", "", "", err
	}
	defer zr.Close()
	if err := fedoraMatchUpdateInfo(zr, target.SourceID, agents,
		advisories, matches, order); err != nil {
		return "", "", "", err
	}
	sum := sha256.Sum256(compressed)
	return modified, hex.EncodeToString(sum[:]), updateInfoURL, nil
}
