package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/ulikunitz/xz"
)

const (
	cveNVDSourceID    = "nvd-cpe"
	cveNVDSourceName  = "NIST NVD CPE product matching"
	cveNVDAllURL      = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-all.json.xz"
	cveNVDModifiedURL = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-modified.json.xz"
	cveNVDStateRPC    = "cve.sources_list"
)

type cveCI struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	TypeName   string            `json:"type_name"`
	Attributes map[string]string `json:"attributes"`
}

type cveProductMapping struct {
	CIID        string
	CIName      string
	Vendor      string
	Product     string
	Version     string
	Key         string
	Description string
}

type cveProductMatch struct {
	CVEID          string
	CIID           string
	ProductKey     string
	ProductVendor  string
	ProductName    string
	ProductVersion string
	CPECriteria    string
	FixedVersion   string
	Confidence     string
	Evidence       string
}

type cveFeedProductMatch struct {
	Type           string `json:"type"`
	CVEID          string `json:"cve_id"`
	CIID           string `json:"ci_id"`
	ProductKey     string `json:"product_key"`
	ProductVendor  string `json:"product_vendor"`
	ProductName    string `json:"product_name"`
	ProductVersion string `json:"product_version"`
	CPECriteria    string `json:"cpe_criteria"`
	FixedVersion   string `json:"fixed_version"`
	Confidence     string `json:"confidence"`
	Evidence       string `json:"evidence"`
	SourceID       string `json:"source_id"`
}

type cveFeedScope struct {
	Type  string `json:"type"`
	CVEID string `json:"cve_id"`
}

type cveSourceState struct {
	ID         string `json:"id"`
	Status     string `json:"status"`
	Checksum   string `json:"checksum"`
	LastSyncAt string `json:"last_sync_at"`
}

func cpeField(value string) string {
	decoded, err := url.PathUnescape(value)
	if err == nil {
		return decoded
	}
	return value
}

func parseCPEFields(value string) []string {
	fields := make([]string, 0, 13)
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c == '\\' && i+1 < len(value) {
			i++
			b.WriteByte(value[i])
			continue
		}
		if c == ':' {
			fields = append(fields, b.String())
			b.Reset()
			continue
		}
		b.WriteByte(c)
	}
	fields = append(fields, b.String())
	return fields
}

func cpeSlugText(value string) string {
	var b strings.Builder
	lastUnderscore := false
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c >= 'A' && c <= 'Z' {
			c = c - 'A' + 'a'
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '-' || c == '+' {
			b.WriteByte(c)
			lastUnderscore = false
		} else if !lastUnderscore && b.Len() > 0 {
			b.WriteByte('_')
			lastUnderscore = true
		}
	}
	return strings.TrimRight(b.String(), "_")
}

func cpeVersionText(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 1 && (value[0] == 'v' || value[0] == 'V') &&
		value[1] >= '0' && value[1] <= '9' {
		value = value[1:]
	}
	return value
}

func cveCILowerAttributes(ci *cveCI) map[string]string {
	attrs := make(map[string]string, len(ci.Attributes))
	for key, value := range ci.Attributes {
		attrs[strings.ToLower(strings.TrimSpace(key))] = value
	}
	return attrs
}

func resolveCPEProductAlias(vendor, product string, vendorExplicit,
	productExplicit bool) (string, string) {
	if !vendorExplicit {
		switch vendor {
		case "ubiquiti", "ubiquiti_networks", "ubiquiti_inc", "unifi":
			vendor = "ui"
		case "deciso", "deciso_systems", "opensense":
			vendor = "opnsense"
		}
	}
	if productExplicit {
		return vendor, product
	}
	switch vendor {
	case "ui":
		switch product {
		case "unifi_dream_machine_pro_max", "unifi_udm_pro_max",
			"udm_pro_max", "udm-pro-max",
			"unifi_dream_machine_pro_max_firmware":
			product = "unifi_dream_machine_pro_max_firmware"
		case "unifi_dream_machine_pro", "unifi_udm_pro", "udm_pro", "udm-pro",
			"unifi_dream_machine_pro_firmware":
			product = "unifi_dream_machine_pro_firmware"
		case "unifi_dream_machine_beast", "unifi_udm_beast", "udm_beast",
			"udm-beast", "unifi_dream_machine_beast_firmware":
			product = "unifi_dream_machine_beast_firmware"
		case "unifi_dream_machine_special_edition", "unifi_udm_se",
			"unifi_dream_machine_se", "udm_se", "udm-se",
			"unifi_dream_machine_special_edition_firmware":
			product = "unifi_dream_machine_special_edition_firmware"
		case "unifi_dream_machine", "unifi_udm", "unifi_udm_dream_machine",
			"udm", "dream_machine", "unifi_dream_machine_router",
			"unifi_dream_machine_udm", "unifi_dream_machine_firmware":
			product = "unifi_dream_machine_firmware"
		}
	case "opnsense":
		switch product {
		case "opensense", "opnsense_firewall", "opnsense_fw", "opnsense_ce":
			product = "opnsense"
		}
	}
	return vendor, product
}

func ciProductMappingFor(ci *cveCI) (cveProductMapping, int, string) {
	attrs := cveCILowerAttributes(ci)
	get := func(key string) string {
		return strings.TrimSpace(attrs[key])
	}
	cpeValue := get("cpe")
	hasAny := cpeValue != "" || get("cpe_vendor") != "" ||
		get("cpe_product") != "" || get("cpe_version") != "" ||
		get("vendor") != "" || get("product") != "" || get("model") != "" ||
		get("engine") != "" || get("technology") != "" ||
		get("version") != "" || get("firmware") != ""
	mapping := cveProductMapping{CIID: ci.ID, CIName: ci.Name}
	if !hasAny {
		return mapping, 0, ""
	}
	parsedVendor, parsedProduct, parsedVersion := "", "", ""
	if cpeValue != "" {
		fields := parseCPEFields(cpeValue)
		if len(fields) >= 6 && fields[0] == "cpe" && fields[1] == "2.3" {
			parsedVendor = cpeField(fields[3])
			parsedProduct = cpeField(fields[4])
			parsedVersion = cpeField(fields[5])
			if parsedVersion == "*" || parsedVersion == "-" {
				parsedVersion = ""
			}
		}
	}
	first := func(values ...string) string {
		for _, value := range values {
			value = strings.TrimSpace(value)
			if value != "" {
				return value
			}
		}
		return ""
	}
	vendorExplicit := get("cpe_vendor") != "" || parsedVendor != ""
	productExplicit := get("cpe_product") != "" || parsedProduct != ""
	vendorRaw := first(get("cpe_vendor"), parsedVendor, get("vendor"))
	productRaw := first(get("cpe_product"), parsedProduct, get("product"),
		get("model"), get("engine"), get("technology"))
	versionRaw := first(get("cpe_version"), parsedVersion, get("version"),
		get("firmware"))
	vendor := cveLimit(cpeSlugText(vendorRaw), 255)
	product := cveLimit(cpeSlugText(productRaw), 255)
	vendor, product = resolveCPEProductAlias(vendor, product, vendorExplicit,
		productExplicit)
	mapping.Vendor = cveLimit(vendor, 255)
	mapping.Product = cveLimit(product, 255)
	mapping.Version = cveLimit(cpeVersionText(versionRaw), 255)
	if mapping.Vendor == "" || mapping.Product == "" || mapping.Version == "" {
		return mapping, 1, "Product mapping requires vendor, product, and version"
	}
	mapping.Key = cveLimit(mapping.Vendor+":"+mapping.Product+":"+mapping.Version, 255)
	mapping.Description = fmt.Sprintf("%s/%s %s",
		cveLimit(mapping.Vendor, 120), cveLimit(mapping.Product, 120),
		cveLimit(mapping.Version, 100))
	return mapping, 2, ""
}

func (c *cveSync) loadCIs() ([]cveCI, error) {
	var result []cveCI
	offset := 0
	for {
		var page struct {
			Items []cveCI `json:"items"`
			Total int     `json:"total"`
		}
		if err := c.rpc.callResult("cis.list", map[string]any{
			"limit":         200,
			"offset":        offset,
			"include_attrs": true,
		}, "cve-sync", &page); err != nil {
			return nil, err
		}
		result = append(result, page.Items...)
		offset += len(page.Items)
		if len(page.Items) == 0 || offset >= page.Total {
			break
		}
	}
	return result, nil
}

func (c *cveSync) loadCVESourceState() (map[string]cveSourceState, error) {
	var response struct {
		Items []cveSourceState `json:"items"`
	}
	if err := c.rpc.callResult(cveNVDStateRPC, map[string]any{},
		"cve-sync", &response); err != nil {
		return nil, err
	}
	result := make(map[string]cveSourceState, len(response.Items))
	for i := range response.Items {
		result[response.Items[i].ID] = response.Items[i]
	}
	return result, nil
}

func productMappingFingerprint(mappings []cveProductMapping) string {
	lines := make([]string, 0, len(mappings))
	for i := range mappings {
		m := &mappings[i]
		lines = append(lines, m.CIID+"\x00"+m.Vendor+"\x00"+
			m.Product+"\x00"+m.Version)
	}
	sort.Strings(lines)
	hash := sha256.New()
	for _, line := range lines {
		_, _ = io.WriteString(hash, line)
		_, _ = io.WriteString(hash, "\n")
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func nvdSyncNeedsFull(previous *cveSourceState, fingerprint string,
	now time.Time) bool {
	if previous == nil || previous.Status != "ok" ||
		previous.Checksum != fingerprint || previous.LastSyncAt == "" {
		return true
	}
	last, err := time.Parse(time.RFC3339, previous.LastSyncAt)
	if err != nil {
		return true
	}
	return now.Sub(last) > 6*24*time.Hour
}

type nvdDescription struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type nvdCVSSData struct {
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity"`
	VectorString string  `json:"vectorString"`
}

type nvdCVSSMetric struct {
	Type     string      `json:"type"`
	Source   string      `json:"source"`
	CVSSData nvdCVSSData `json:"cvssData"`
}

type nvdMetrics struct {
	CVSSMetricV40 []nvdCVSSMetric `json:"cvssMetricV40"`
	CVSSMetricV31 []nvdCVSSMetric `json:"cvssMetricV31"`
	CVSSMetricV30 []nvdCVSSMetric `json:"cvssMetricV30"`
	CVSSMetricV2  []nvdCVSSMetric `json:"cvssMetricV2"`
}

type nvdCPEMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
}

type nvdNode struct {
	Operator string        `json:"operator"`
	Negate   bool          `json:"negate"`
	CPEMatch []nvdCPEMatch `json:"cpeMatch"`
	Children []nvdNode     `json:"children"`
}

type nvdConfiguration struct {
	Nodes []nvdNode `json:"nodes"`
}

type nvdReference struct {
	URL    string   `json:"url"`
	Source string   `json:"source"`
	Tags   []string `json:"tags"`
}

type nvdCVEItem struct {
	ID             string             `json:"id"`
	VulnStatus     string             `json:"vulnStatus"`
	Published      string             `json:"published"`
	LastModified   string             `json:"lastModified"`
	Descriptions   []nvdDescription   `json:"descriptions"`
	Metrics        nvdMetrics         `json:"metrics"`
	Configurations []nvdConfiguration `json:"configurations"`
	References     []nvdReference     `json:"references"`
}

func cleanSingleLine(value string) string {
	return strings.Join(strings.Fields(value), " ")
}

func nvdTitle(cveID, description string) string {
	text := cleanSingleLine(description)
	if text == "" {
		return cveID
	}
	return cveLimit(text, 160)
}

func nvdAdvisoryFor(item *nvdCVEItem) *cveAdvisory {
	description := ""
	for i := range item.Descriptions {
		desc := &item.Descriptions[i]
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(desc.Lang)), "en") {
			description = strings.TrimSpace(desc.Value)
			break
		}
	}
	if description == "" {
		for i := range item.Descriptions {
			if value := strings.TrimSpace(item.Descriptions[i].Value); value != "" {
				description = value
				break
			}
		}
	}
	score := 0.0
	vector := ""
	severity := "unknown"
	groups := [][]nvdCVSSMetric{
		item.Metrics.CVSSMetricV40,
		item.Metrics.CVSSMetricV31,
		item.Metrics.CVSSMetricV30,
		item.Metrics.CVSSMetricV2,
	}
	for _, group := range groups {
		for i := range group {
			metric := &group[i]
			value := metric.CVSSData.BaseScore
			vec := strings.TrimSpace(metric.CVSSData.VectorString)
			if value == 0 && strings.HasPrefix(vec, "CVSS:3") {
				value = cvssV3Score(vec)
			}
			if value <= 0 && strings.TrimSpace(metric.CVSSData.BaseSeverity) == "" {
				continue
			}
			if value < 0 {
				value = 0
			}
			score = value
			vector = cveLimit(vec, 255)
			severity = normalizeSeverity(metric.CVSSData.BaseSeverity, score)
			if severity == "unknown" && score > 0 {
				severity = cveSeverityFromScore(score)
			}
			break
		}
		if score > 0 || severity != "unknown" {
			break
		}
	}
	refs := make([]cveReference, 0, 16)
	seen := make(map[string]bool)
	for i := range item.References {
		rawURL := strings.TrimSpace(item.References[i].URL)
		if rawURL == "" || seen[rawURL] || len(refs) >= 50 ||
			!cveTrustedURL(rawURL) {
			continue
		}
		seen[rawURL] = true
		refs = append(refs, cveReference{
			Type: "REFERENCE",
			URL:  cveLimit(rawURL, 1024),
		})
	}
	return &cveAdvisory{
		CVEID:       item.ID,
		Title:       nvdTitle(item.ID, description),
		Description: cveLimit(description, 16000),
		Severity:    severity,
		CVSSScore:   score,
		CVSSVector:  vector,
		Published:   cveLimit(item.Published, 31),
		Modified:    cveLimit(item.LastModified, 31),
		References:  refs,
	}
}

func nvdVersionRangeMatches(subjectVersion string, match *nvdCPEMatch,
	rawCriteriaVersion string) (bool, string, string) {
	subject := strings.TrimSpace(subjectVersion)
	criteriaVersion := strings.TrimSpace(cpeField(rawCriteriaVersion))
	startIncluding := strings.TrimSpace(cpeField(match.VersionStartIncluding))
	startExcluding := strings.TrimSpace(cpeField(match.VersionStartExcluding))
	endIncluding := strings.TrimSpace(cpeField(match.VersionEndIncluding))
	endExcluding := strings.TrimSpace(cpeField(match.VersionEndExcluding))
	hasRange := startIncluding != "" || startExcluding != "" ||
		endIncluding != "" || endExcluding != ""
	exact := criteriaVersion != "" && criteriaVersion != "*" &&
		criteriaVersion != "-"
	if !exact && !hasRange {
		if criteriaVersion == "-" {
			return false, "", ""
		}
		return true, "medium", "any version"
	}
	if exact && !strings.EqualFold(subject, criteriaVersion) &&
		compareCPEVersion(subject, criteriaVersion) != 0 {
		return false, "", ""
	}
	if startIncluding != "" && compareCPEVersion(subject, startIncluding) < 0 {
		return false, "", ""
	}
	if startExcluding != "" && compareCPEVersion(subject, startExcluding) <= 0 {
		return false, "", ""
	}
	if endIncluding != "" && compareCPEVersion(subject, endIncluding) > 0 {
		return false, "", ""
	}
	if endExcluding != "" && compareCPEVersion(subject, endExcluding) >= 0 {
		return false, "", ""
	}
	parts := make([]string, 0, 4)
	if exact {
		parts = append(parts, "version "+criteriaVersion)
	}
	if startIncluding != "" {
		parts = append(parts, ">="+startIncluding)
	}
	if startExcluding != "" {
		parts = append(parts, ">"+startExcluding)
	}
	if endIncluding != "" {
		parts = append(parts, "<="+endIncluding)
	}
	if endExcluding != "" {
		parts = append(parts, "<"+endExcluding)
	}
	detail := strings.Join(parts, ", ")
	if detail == "" {
		detail = "any version"
	}
	return true, "high", detail
}

func nvdFixedVersion(match *nvdCPEMatch) string {
	if value := strings.TrimSpace(cpeField(match.VersionEndExcluding)); value != "" {
		return cveLimit(value, 255)
	}
	if value := strings.TrimSpace(cpeField(match.VersionEndIncluding)); value != "" {
		return cveLimit("> "+value, 255)
	}
	return ""
}

func nvdWindowsCriteriaCompatible(fields []string, mapping *cveWindowsMapping) bool {
	targetSW := ""
	if len(fields) > 10 {
		targetSW = strings.ToLower(strings.TrimSpace(cpeField(fields[10])))
	}
	packageSource := strings.ToLower(strings.TrimSpace(mapping.PackageSource))
	if packageSource == "" {
		packageSource = cveWindowsPackageSource
	}
	if packageSource == cveWindowsPackageSource {
		if targetSW != "" && targetSW != "*" && targetSW != "-" &&
			targetSW != "windows" && !strings.HasPrefix(targetSW, "windows_") {
			return false
		}
	} else {
		if targetSW != "" && targetSW != "*" && targetSW != "-" &&
			targetSW != "linux" && targetSW != "linux_kernel" {
			return false
		}
	}
	targetHW := ""
	if len(fields) > 11 {
		targetHW = strings.ToLower(strings.TrimSpace(cpeField(fields[11])))
	}
	if targetHW != "" && targetHW != "*" && targetHW != "-" {
		if mapping.TargetHW == "" || targetHW != mapping.TargetHW {
			return false
		}
	}
	return true
}

func walkNVDNodes(nodes []nvdNode, callback func(nvdCPEMatch)) {
	for i := range nodes {
		node := &nodes[i]
		for j := range node.CPEMatch {
			callback(node.CPEMatch[j])
		}
		if len(node.Children) > 0 {
			walkNVDNodes(node.Children, callback)
		}
	}
}

func parseNVDFeed(data []byte, mappings []cveProductMapping, incremental bool,
	sourceID string, advisories map[string]*cveAdvisory,
	matches map[string]*cveProductMatch, order *[]string,
	scope *[]string) error {
	return parseNVDFeedExtended(data, mappings, nil, incremental, sourceID,
		advisories, matches, order, nil, nil, scope)
}

func parseNVDFeedExtended(data []byte, mappings []cveProductMapping,
	windowsMappings []cveWindowsMapping, incremental bool, sourceID string,
	advisories map[string]*cveAdvisory, matches map[string]*cveProductMatch,
	order *[]string, agentMatches map[string]*cveMatch,
	agentOrder *[]string, scope *[]string) error {
	index := make(map[string][]*cveProductMapping)
	for i := range mappings {
		mapping := &mappings[i]
		key := mapping.Vendor + "\x00" + mapping.Product
		index[key] = append(index[key], mapping)
	}
	windowsIndex := make(map[string][]*cveWindowsMapping)
	for i := range windowsMappings {
		mapping := &windowsMappings[i]
		key := strings.ToLower(mapping.Vendor) + "\x00" +
			strings.ToLower(mapping.Product)
		windowsIndex[key] = append(windowsIndex[key], mapping)
	}
	reader, err := xz.NewReader(bytes.NewReader(data))
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(reader)
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return fmt.Errorf("NVD feed is not a JSON object")
	}
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return err
		}
		key, _ := keyToken.(string)
		if key != "cve_items" {
			var discard json.RawMessage
			if err := decoder.Decode(&discard); err != nil {
				return err
			}
			continue
		}
		arrayToken, err := decoder.Token()
		if err != nil {
			return err
		}
		if delim, ok := arrayToken.(json.Delim); !ok || delim != '[' {
			return fmt.Errorf("NVD cve_items is not an array")
		}
		for decoder.More() {
			var item nvdCVEItem
			if err := decoder.Decode(&item); err != nil {
				return err
			}
			if item.ID == "" {
				continue
			}
			if incremental && cveIDPattern.FindString(item.ID) == item.ID &&
				len(item.ID) <= 63 {
				*scope = append(*scope, item.ID)
			}
			if strings.EqualFold(strings.TrimSpace(item.VulnStatus), "Rejected") ||
				len(item.Configurations) == 0 {
				continue
			}
			var advisory *cveAdvisory
			for ci := range item.Configurations {
				walkNVDNodes(item.Configurations[ci].Nodes,
					func(cpeMatch nvdCPEMatch) {
						if !cpeMatch.Vulnerable {
							return
						}
						fields := parseCPEFields(cpeMatch.Criteria)
						if len(fields) < 6 {
							return
						}
						vendor := cpeField(strings.ToLower(fields[3]))
						product := cpeField(strings.ToLower(fields[4]))
						if vendor == "" || vendor == "*" || product == "" ||
							product == "*" {
							return
						}
						subjects := index[vendor+"\x00"+product]
						windowsSubjects := windowsIndex[vendor+"\x00"+product]
						if len(subjects) == 0 && len(windowsSubjects) == 0 {
							return
						}
						fixed := nvdFixedVersion(&cpeMatch)
						for _, mapping := range subjects {
							matched, confidence, detail :=
								nvdVersionRangeMatches(mapping.Version, &cpeMatch, fields[5])
							if !matched {
								continue
							}
							if advisory == nil {
								advisory = nvdAdvisoryFor(&item)
							}
							evidence := fmt.Sprintf(
								"NVD CPE match %s (%s; mapped version %s)",
								cpeMatch.Criteria, detail, mapping.Version)
							evidence = cveLimit(evidence, 1023)
							matchKey := item.ID + "\x00" + mapping.CIID +
								"\x00" + mapping.Key
							if existing, ok := matches[matchKey]; ok {
								if existing.Confidence != "high" &&
									confidence == "high" {
									existing.Confidence = confidence
									existing.CPECriteria = cveLimit(cpeMatch.Criteria, 511)
									existing.FixedVersion = fixed
									existing.Evidence = evidence
								} else if existing.FixedVersion == "" && fixed != "" {
									existing.FixedVersion = fixed
								}
								continue
							}
							match := &cveProductMatch{
								CVEID:          item.ID,
								CIID:           mapping.CIID,
								ProductKey:     mapping.Key,
								ProductVendor:  mapping.Vendor,
								ProductName:    mapping.Product,
								ProductVersion: mapping.Version,
								CPECriteria:    cveLimit(cpeMatch.Criteria, 511),
								FixedVersion:   fixed,
								Confidence:     confidence,
								Evidence:       evidence,
							}
							matches[matchKey] = match
							*order = append(*order, matchKey)
						}
						if len(windowsSubjects) > 0 && agentMatches != nil &&
							agentOrder != nil {
							for _, mapping := range windowsSubjects {
								if !nvdWindowsCriteriaCompatible(fields, mapping) {
									continue
								}
								matched, confidence, detail :=
									nvdVersionRangeMatches(mapping.Version, &cpeMatch, fields[5])
								if !matched {
									continue
								}
								if advisory == nil {
									advisory = nvdAdvisoryFor(&item)
								}
								packageSource := strings.ToLower(strings.TrimSpace(mapping.PackageSource))
								if packageSource == "" {
									packageSource = cveWindowsPackageSource
								}
								platformLabel := "Windows"
								if packageSource != cveWindowsPackageSource {
									platformLabel = strings.ToUpper(packageSource[:1]) + packageSource[1:]
								}
								evidence := fmt.Sprintf(
									"NVD CPE match %s (%s; mapped %s/%s %s; %s %s version %s)",
									cpeMatch.Criteria, detail, mapping.Vendor,
									mapping.Product, mapping.Version, platformLabel,
									map[bool]string{true: "OS", false: "application"}[mapping.IsOS],
									mapping.PackageVersion)
								evidence = cveLimit(evidence, 1023)
								matchKey := item.ID + "\x00" + mapping.AgentID +
									"\x00" + mapping.AppKey
								if existing, ok := agentMatches[matchKey]; ok {
									if existing.FixedVersion == "" && fixed != "" {
										existing.FixedVersion = fixed
									}
									if existing.Confidence != "high" &&
										confidence == "high" {
										existing.Confidence = confidence
										if existing.FixedVersion == "" {
											existing.FixedVersion = fixed
										}
										existing.Evidence = evidence
										existing.SourcePackage = mapping.SourcePackage
									}
									continue
								}
								match := &cveMatch{
									CVEID:          item.ID,
									AgentID:        mapping.AgentID,
									AppKey:         mapping.AppKey,
									PackageName:    mapping.PackageName,
									PackageVersion: mapping.PackageVersion,
									PackageSource:  packageSource,
									SourcePackage:  mapping.SourcePackage,
									FixedVersion:   fixed,
									Confidence:     confidence,
									Evidence:       evidence,
									SourceID:       sourceID,
								}
								agentMatches[matchKey] = match
								*agentOrder = append(*agentOrder, matchKey)
							}
						}
					})
			}
			if advisory != nil {
				advisory.SourceID = sourceID
				mergeCVEAdvisory(advisories, advisory)
			}
		}
		if _, err := decoder.Token(); err != nil {
			return err
		}
	}
	_, err = decoder.Token()
	return err
}

func (c *cveSync) writeProductAndImport(meta cveFeedMeta,
	advisories map[string]*cveAdvisory,
	matches map[string]*cveProductMatch, order []string,
	agentMatches map[string]*cveMatch, agentOrder []string,
	scope []string) error {
	file, err := os.CreateTemp("", "cmdb-cve-*.ndjson")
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
			return fmt.Errorf("normalized CVE feed line is too long")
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
		if meta.Incremental {
			for _, cveID := range scope {
				if err := encode(cveFeedScope{Type: "scope", CVEID: cveID}); err != nil {
					file.Close()
					return err
				}
			}
		}
		keys := make([]string, 0, len(advisories))
		for id := range advisories {
			keys = append(keys, id)
		}
		sort.Strings(keys)
		for _, id := range keys {
			adv := advisories[id]
			refs := adv.References
			if refs == nil {
				refs = []cveReference{}
			}
			if err := encode(cveFeedAdvisory{
				Type:        "advisory",
				CVEID:       adv.CVEID,
				Title:       cveLimit(adv.Title, 500),
				Description: cveLimit(adv.Description, 16000),
				Severity:    adv.Severity,
				CVSSScore:   adv.CVSSScore,
				CVSSVector:  cveLimit(adv.CVSSVector, 255),
				Published:   cveLimit(adv.Published, 31),
				Modified:    cveLimit(adv.Modified, 31),
				KEV:         adv.KEV,
				EPSS:        adv.EPSS,
				References:  refs,
				SourceID:    meta.SourceID,
			}); err != nil {
				file.Close()
				return err
			}
		}
		for _, key := range order {
			match, ok := matches[key]
			if !ok {
				continue
			}
			if err := encode(cveFeedProductMatch{
				Type:           "product_match",
				CVEID:          match.CVEID,
				CIID:           match.CIID,
				ProductKey:     cveLimit(match.ProductKey, 255),
				ProductVendor:  cveLimit(match.ProductVendor, 255),
				ProductName:    cveLimit(match.ProductName, 255),
				ProductVersion: cveLimit(match.ProductVersion, 255),
				CPECriteria:    cveLimit(match.CPECriteria, 511),
				FixedVersion:   cveLimit(match.FixedVersion, 255),
				Confidence:     cveLimit(match.Confidence, 15),
				Evidence:       cveLimit(match.Evidence, 1023),
				SourceID:       meta.SourceID,
			}); err != nil {
				file.Close()
				return err
			}
		}
		for _, key := range agentOrder {
			match, ok := agentMatches[key]
			if !ok {
				continue
			}
			if err := encode(cveFeedMatch{
				Type:           "match",
				CVEID:          match.CVEID,
				AgentID:        match.AgentID,
				AppKey:         cveLimit(match.AppKey, 255),
				PackageName:    cveLimit(match.PackageName, 255),
				PackageVersion: cveLimit(match.PackageVersion, 255),
				PackageSource:  cveLimit(match.PackageSource, 31),
				SourcePackage:  cveLimit(match.SourcePackage, 255),
				FixedVersion:   cveLimit(match.FixedVersion, 255),
				Confidence:     cveLimit(match.Confidence, 15),
				Evidence:       cveLimit(match.Evidence, 1023),
				SourceID:       meta.SourceID,
			}); err != nil {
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

func (c *cveSync) syncNVDProducts(ctx context.Context, agents []cveAgent,
	kev map[string]bool, epss map[string]float64) {
	started := time.Now()
	cis, err := c.loadCIs()
	if err != nil {
		log.Printf("cve-sync: cannot list CIs for NVD product mapping: %v", err)
		return
	}
	var mappings []cveProductMapping
	for i := range cis {
		mapping, state, _ := ciProductMappingFor(&cis[i])
		if state == 2 {
			mappings = append(mappings, mapping)
		}
	}
	windowsMappings := buildWindowsMappings(agents)
	states, err := c.loadCVESourceState()
	if err != nil {
		log.Printf("cve-sync: cannot read CVE source state: %v", err)
		return
	}
	previous, hasPrevious := states[cveNVDSourceID]
	fingerprint := nvdMappingFingerprint(mappings, windowsMappings)
	if len(mappings) == 0 && len(windowsMappings) == 0 {
		if !hasPrevious {
			return
		}
		meta := cveFeedMeta{
			Type:           "meta",
			SourceID:       cveNVDSourceID,
			Name:           cveNVDSourceName,
			Kind:           "nvd-cpe",
			URL:            cveNVDAllURL,
			Status:         "ok",
			SyncedAt:       cveNow(),
			Checksum:       fingerprint,
			DurationMillis: time.Since(started).Milliseconds(),
		}
		if err := c.writeProductAndImport(meta, nil, nil, nil, nil, nil, nil); err != nil {
			log.Printf("cve-sync: import %s failed: %v", cveNVDSourceID, err)
		}
		return
	}
	full := nvdSyncNeedsFull(func() *cveSourceState {
		if hasPrevious {
			return &previous
		}
		return nil
	}(), fingerprint, time.Now().UTC())
	feedURL := cveNVDAllURL
	limit := int64(160 << 20)
	if !full {
		feedURL = cveNVDModifiedURL
		limit = 16 << 20
	}
	data, lastModified, err := c.fetchBytes(ctx, feedURL, limit)
	if err != nil {
		_ = c.importMetaOnly(cveNVDSourceID, cveNVDSourceName, "nvd-cpe",
			cveNVDAllURL, "error", err.Error(), "", time.Since(started))
		log.Printf("cve-sync: NVD feed fetch failed: %v", err)
		return
	}
	advisories := make(map[string]*cveAdvisory)
	matches := make(map[string]*cveProductMatch)
	agentMatches := make(map[string]*cveMatch)
	var order []string
	var agentOrder []string
	var scope []string
	if err := parseNVDFeedExtended(data, mappings, windowsMappings, !full,
		cveNVDSourceID, advisories, matches, &order, agentMatches,
		&agentOrder, &scope); err != nil {
		_ = c.importMetaOnly(cveNVDSourceID, cveNVDSourceName, "nvd-cpe",
			cveNVDAllURL, "error", err.Error(), "", time.Since(started))
		log.Printf("cve-sync: NVD feed parse failed: %v", err)
		return
	}
	for id, advisory := range advisories {
		advisory.KEV = kev != nil && kev[strings.ToUpper(id)]
		advisory.EPSS = 0
		if epss != nil {
			advisory.EPSS = epss[strings.ToUpper(id)]
		}
	}
	matchCount := len(order) + len(agentOrder)
	meta := cveFeedMeta{
		Type:           "meta",
		SourceID:       cveNVDSourceID,
		Name:           cveNVDSourceName,
		Kind:           "nvd-cpe",
		URL:            cveNVDAllURL,
		Status:         "ok",
		SyncedAt:       cveNow(),
		LastModified:   cveLimit(lastModified, 31),
		Checksum:       fingerprint,
		AdvisoryCount:  len(advisories),
		MatchCount:     matchCount,
		DurationMillis: time.Since(started).Milliseconds(),
		Incremental:    !full,
	}
	if err := c.writeProductAndImport(meta, advisories, matches, order,
		agentMatches, agentOrder, scope); err != nil {
		log.Printf("cve-sync: import %s failed: %v", cveNVDSourceID, err)
		return
	}
	mode := "full"
	if !full {
		mode = "incremental"
	}
	log.Printf("cve-sync: %s status=ok mode=%s advisories=%d matches=%d duration=%s",
		cveNVDSourceID, mode, len(advisories), matchCount,
		time.Since(started).Round(time.Millisecond))
}
