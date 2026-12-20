package main

import (
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

type ovalReference struct {
	Source string `xml:"source,attr"`
	RefID  string `xml:"ref_id,attr"`
	RefURL string `xml:"ref_url,attr"`
}

type ovalAdvisoryCVE struct {
	Href         string `xml:"href,attr"`
	Priority     string `xml:"priority,attr"`
	Public       string `xml:"public,attr"`
	CVSSScore    string `xml:"cvss_score,attr"`
	CVSSVector   string `xml:"cvss_vector,attr"`
	CVSSSeverity string `xml:"cvss_severity,attr"`
	Value        string `xml:",chardata"`
}

type ovalAdvisory struct {
	Severity   string            `xml:"severity"`
	PublicDate string            `xml:"public_date"`
	CVEs       []ovalAdvisoryCVE `xml:"cve"`
}

type ovalMetadata struct {
	Title       string          `xml:"title"`
	Description string          `xml:"description"`
	References  []ovalReference `xml:"reference"`
	Advisories  []ovalAdvisory  `xml:"advisory"`
}

type ovalCriterion struct {
	TestRef string `xml:"test_ref,attr"`
	Comment string `xml:"comment,attr"`
}

type ovalCriteria struct {
	Operator  string          `xml:"operator,attr"`
	Comment   string          `xml:"comment,attr"`
	Criteria  []ovalCriteria  `xml:"criteria"`
	Criterion []ovalCriterion `xml:"criterion"`
}

type ovalDefinition struct {
	ID       string       `xml:"id,attr"`
	Class    string       `xml:"class,attr"`
	Metadata ovalMetadata `xml:"metadata"`
	Criteria ovalCriteria `xml:"criteria"`
}

type ovalObjectRef struct {
	Ref string `xml:"object_ref,attr"`
}

type ovalStateRef struct {
	Ref string `xml:"state_ref,attr"`
}

type ovalTest struct {
	ID      string        `xml:"id,attr"`
	Comment string        `xml:"comment,attr"`
	Object  ovalObjectRef `xml:"object"`
	State   ovalStateRef  `xml:"state"`
}

type ovalName struct {
	VarRef string `xml:"var_ref,attr"`
	Value  string `xml:",chardata"`
}

type ovalObject struct {
	ID      string   `xml:"id,attr"`
	Comment string   `xml:"comment,attr"`
	Name    ovalName `xml:"name"`
}

type ovalEVR struct {
	Operation string `xml:"operation,attr"`
	Datatype  string `xml:"datatype,attr"`
	Value     string `xml:",chardata"`
}

type ovalState struct {
	ID  string  `xml:"id,attr"`
	EVR ovalEVR `xml:"evr"`
}

type ovalConstantVariable struct {
	ID     string   `xml:"id,attr"`
	Values []string `xml:"value"`
}

type ovalGenerator struct {
	Timestamp string `xml:"timestamp"`
}

type ovalPackageCheck struct {
	Names      []string
	Fixed      string
	Inclusive  bool
	NoFixed    bool
	Confidence string
}

type ovalParsed struct {
	definitions []ovalDefinition
	tests       map[string]ovalTest
	objects     map[string]ovalObject
	states      map[string]ovalState
	variables   map[string]ovalConstantVariable
	generator   string
}

var cveIDPattern = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

func flattenCriteria(c ovalCriteria, out *[]ovalCriterion) {
	for _, item := range c.Criterion {
		*out = append(*out, item)
	}
	for i := range c.Criteria {
		flattenCriteria(c.Criteria[i], out)
	}
}

func ovalCVEFromMetadata(meta *ovalMetadata) string {
	for i := range meta.References {
		ref := &meta.References[i]
		if strings.EqualFold(ref.Source, "CVE") && cveIDPattern.MatchString(ref.RefID) {
			return cveIDPattern.FindString(ref.RefID)
		}
	}
	for i := range meta.Advisories {
		for j := range meta.Advisories[i].CVEs {
			if id := cveIDPattern.FindString(meta.Advisories[i].CVEs[j].Value); id != "" {
				return id
			}
		}
	}
	if id := cveIDPattern.FindString(meta.Title); id != "" {
		return id
	}
	return ""
}

func ovalSeverity(meta *ovalMetadata) (string, float64, string, string) {
	severity := ""
	advisorySeverity := ""
	priority := ""
	score := 0.0
	vector := ""
	published := ""
	for i := range meta.Advisories {
		adv := &meta.Advisories[i]
		if advisorySeverity == "" {
			advisorySeverity = adv.Severity
		}
		if published == "" {
			published = adv.PublicDate
		}
		for j := range adv.CVEs {
			cve := &adv.CVEs[j]
			if vector == "" {
				vector = cve.CVSSVector
			}
			if score == 0 {
				if parsed, err := strconv.ParseFloat(strings.TrimSpace(cve.CVSSScore), 64); err == nil {
					score = parsed
				}
			}
			if severity == "" {
				severity = cve.CVSSSeverity
			}
			if priority == "" {
				priority = cve.Priority
			}
			if published == "" && len(cve.Public) == 8 {
				published = cve.Public[0:4] + "-" + cve.Public[4:6] + "-" + cve.Public[6:8]
			}
		}
	}
	if score == 0 && vector != "" {
		score = cvssV3Score(vector)
	}
	label := severity
	if label == "" {
		label = advisorySeverity
	}
	if label == "" {
		label = priority
	}
	if score > 0 {
		label = cveSeverityFromScore(score)
	}
	return normalizeSeverity(label, score), score, vector, published
}

func ovalReferences(meta *ovalMetadata) []cveReference {
	seen := make(map[string]bool)
	refs := make([]cveReference, 0, 8)
	add := func(kind, url string) {
		url = strings.TrimSpace(url)
		if url == "" || seen[url] || len(refs) >= 50 {
			return
		}
		seen[url] = true
		refs = append(refs, cveReference{Type: kind, URL: url})
	}
	for i := range meta.References {
		ref := &meta.References[i]
		kind := strings.ToUpper(strings.TrimSpace(ref.Source))
		if kind == "" {
			kind = "REFERENCE"
		}
		add(kind, ref.RefURL)
	}
	for i := range meta.Advisories {
		for j := range meta.Advisories[i].CVEs {
			add("ADVISORY", meta.Advisories[i].CVEs[j].Href)
		}
	}
	return refs
}

func parseOVAL(r io.Reader) (*ovalParsed, error) {
	decoder := xml.NewDecoder(r)
	parsed := &ovalParsed{
		tests:     make(map[string]ovalTest),
		objects:   make(map[string]ovalObject),
		states:    make(map[string]ovalState),
		variables: make(map[string]ovalConstantVariable),
	}
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		start, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		switch start.Name.Local {
		case "generator":
			var gen ovalGenerator
			if err := decoder.DecodeElement(&gen, &start); err != nil {
				return nil, err
			}
			if gen.Timestamp != "" {
				parsed.generator = strings.TrimSpace(gen.Timestamp)
			}
		case "definition":
			var def ovalDefinition
			if err := decoder.DecodeElement(&def, &start); err != nil {
				return nil, err
			}
			parsed.definitions = append(parsed.definitions, def)
		case "dpkginfo_test":
			var test ovalTest
			if err := decoder.DecodeElement(&test, &start); err != nil {
				return nil, err
			}
			parsed.tests[test.ID] = test
		case "dpkginfo_object":
			var object ovalObject
			if err := decoder.DecodeElement(&object, &start); err != nil {
				return nil, err
			}
			parsed.objects[object.ID] = object
		case "dpkginfo_state":
			var state ovalState
			if err := decoder.DecodeElement(&state, &start); err != nil {
				return nil, err
			}
			parsed.states[state.ID] = state
		case "constant_variable":
			var variable ovalConstantVariable
			if err := decoder.DecodeElement(&variable, &start); err != nil {
				return nil, err
			}
			parsed.variables[variable.ID] = variable
		}
	}
	return parsed, nil
}

func ovalPackageChecks(parsed *ovalParsed, criteria ovalCriteria) []ovalPackageCheck {
	var refs []ovalCriterion
	flattenCriteria(criteria, &refs)
	checks := make([]ovalPackageCheck, 0, len(refs))
	for _, ref := range refs {
		test, ok := parsed.tests[ref.TestRef]
		if !ok || test.Object.Ref == "" {
			continue
		}
		object, ok := parsed.objects[test.Object.Ref]
		if !ok {
			continue
		}
		var names []string
		if object.Name.VarRef != "" {
			if variable, ok := parsed.variables[object.Name.VarRef]; ok {
				names = append(names, variable.Values...)
			}
		} else if strings.TrimSpace(object.Name.Value) != "" {
			names = append(names, strings.TrimSpace(object.Name.Value))
		}
		if len(names) == 0 {
			continue
		}
		check := ovalPackageCheck{Names: names, Confidence: "medium"}
		if test.State.Ref != "" {
			if state, ok := parsed.states[test.State.Ref]; ok {
				fixed := strings.TrimSpace(state.EVR.Value)
				op := strings.ToLower(strings.TrimSpace(state.EVR.Operation))
				switch {
				case fixed == "" || fixed == "0":
					check.NoFixed = true
				case op == "less than" || op == "":
					check.Fixed = fixed
					check.Confidence = "high"
				case op == "less than or equal":
					check.Fixed = fixed
					check.Inclusive = true
					check.Confidence = "high"
				default:
					// Unknown OVAL state operation: do not make a claim.
					continue
				}
			} else {
				check.NoFixed = true
			}
		} else {
			check.NoFixed = true
		}
		checks = append(checks, check)
	}
	return checks
}

type ovalInstalledApp struct {
	AgentID       string
	AppKey        string
	Version       string
	SourcePackage string
	SourceVersion string
}

func ovalMatchSource(parsed *ovalParsed, sourceID, kind string, agents []cveAgent,
	advisories map[string]*cveAdvisory, matches map[string]*cveMatch, order *[]string) {
	label := "Ubuntu"
	if kind == "debian" {
		label = "Debian"
	}
	appsByPackage := make(map[string][]ovalInstalledApp)
	for i := range agents {
		agent := &agents[i]
		for j := range agent.Apps {
			app := &agent.Apps[j]
			if !strings.EqualFold(app.Source, "deb") {
				continue
			}
			name := app.Name
			version := app.Version
			sourcePackage := app.SourcePackage
			if sourcePackage == "" {
				sourcePackage = app.Name
			}
			sourceVersion := app.SourceVersion
			if sourceVersion == "" {
				sourceVersion = app.Version
			}
			key := name
			if kind == "debian" {
				key = sourcePackage
				version = sourceVersion
			}
			appsByPackage[key] = append(appsByPackage[key], ovalInstalledApp{
				AgentID:       agent.ID,
				AppKey:        app.Key,
				Version:       version,
				SourcePackage: sourcePackage,
				SourceVersion: sourceVersion,
			})
		}
	}
	if len(appsByPackage) == 0 {
		return
	}
	for i := range parsed.definitions {
		def := &parsed.definitions[i]
		if def.Class != "vulnerability" {
			continue
		}
		cveID := ovalCVEFromMetadata(&def.Metadata)
		if cveID == "" {
			continue
		}
		checks := ovalPackageChecks(parsed, def.Criteria)
		if len(checks) == 0 {
			continue
		}
		severity, score, vector, published := ovalSeverity(&def.Metadata)
		var advisory *cveAdvisory
		for _, check := range checks {
			for _, name := range check.Names {
				installed := appsByPackage[name]
				if len(installed) == 0 {
					continue
				}
				for _, app := range installed {
					if check.Fixed != "" {
						cmp := compareDebianVersion(app.Version, check.Fixed)
						if cmp > 0 || (cmp == 0 && !check.Inclusive) {
							continue
						}
					}
					evidence := fmt.Sprintf("%s OVAL: package %s %s has no fixed version", label, name, app.Version)
					fixed := ""
					if check.Fixed != "" {
						operator := "<"
						if check.Inclusive {
							operator = "<="
						}
						evidence = fmt.Sprintf("%s OVAL: installed %s %s fixed %s",
							label, app.Version, operator, check.Fixed)
						fixed = check.Fixed
					}
					key := cveID + "\x00" + app.AgentID + "\x00" + app.AppKey
					if existing, ok := matches[key]; ok {
						if existing.FixedVersion == "" && fixed != "" {
							existing.FixedVersion = fixed
							existing.Evidence = evidence
							existing.Confidence = check.Confidence
							existing.VendorStatus = fixedVendorStatus(fixed)
							existing.VendorStatusSource = sourceID
						}
						continue
					}
					if advisory == nil {
						advisory = &cveAdvisory{
							CVEID:       cveID,
							Title:       cveLimit(def.Metadata.Title, 500),
							Description: cveLimit(def.Metadata.Description, 16000),
							Severity:    severity,
							CVSSScore:   score,
							CVSSVector:  cveLimit(vector, 255),
							Published:   cveLimit(published, 31),
							References:  ovalReferences(&def.Metadata),
							SourceID:    sourceID,
						}
						if advisory.Title == "" {
							advisory.Title = cveID
						}
						mergeCVEAdvisory(advisories, advisory)
					}
					match := &cveMatch{
						CVEID:              cveID,
						AgentID:            app.AgentID,
						AppKey:             app.AppKey,
						PackageName:        name,
						PackageVersion:     app.Version,
						PackageSource:      "deb",
						SourcePackage:      app.SourcePackage,
						FixedVersion:       fixed,
						Confidence:         check.Confidence,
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
}
