package main

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	cveKEVURL         = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	cveEPSSURL        = "https://epss.cyentia.com/epss_scores-current.csv.gz"
	cveUbuntuOVALBase = "https://security-metadata.canonical.com/oval/com.ubuntu.%s.cve.oval.xml.bz2"
	cveDebianOVALBase = "https://www.debian.org/security/oval/oval-definitions-%s.xml.bz2"
	cveRedHatOSVURL   = "https://osv-vulnerabilities.storage.googleapis.com/Red%20Hat/all.zip"
)

type cveReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type cveAdvisory struct {
	CVEID       string
	Title       string
	Description string
	Severity    string
	CVSSScore   float64
	CVSSVector  string
	Published   string
	Modified    string
	KEV         bool
	EPSS        float64
	References  []cveReference
	SourceID    string
}

type cveMatch struct {
	CVEID              string
	AgentID            string
	AppKey             string
	PackageName        string
	PackageVersion     string
	PackageSource      string
	SourcePackage      string
	FixedVersion       string
	Confidence         string
	Evidence           string
	SourceID           string
	VendorStatus       string
	VendorStatusSource string
	VendorStatusNote   string
}

func fixedVendorStatus(fixed string) string {
	if strings.TrimSpace(fixed) != "" {
		return "fixed"
	}
	return "no_fix_yet"
}

type cveApp struct {
	Key             string `json:"key"`
	Name            string `json:"name"`
	Version         string `json:"version"`
	Publisher       string `json:"publisher"`
	Source          string `json:"source"`
	SourcePackage   string `json:"source_package"`
	SourceVersion   string `json:"source_version"`
	Architecture    string `json:"architecture"`
	InstallLocation string `json:"install_location"`
}

type cveAgent struct {
	ID            string   `json:"id"`
	DisplayName   string   `json:"display_name"`
	Hostname      string   `json:"hostname"`
	Status        string   `json:"status"`
	OSFamily      string   `json:"os_family"`
	OSName        string   `json:"os_name"`
	OSVersion     string   `json:"os_version"`
	Architecture  string   `json:"architecture"`
	KernelVersion string   `json:"kernel_version"`
	CIID          string   `json:"ci_id"`
	CIName        string   `json:"ci_name"`
	Apps          []cveApp `json:"apps"`
}

type cveTarget struct {
	SourceID string
	Name     string
	Kind     string
	URL      string
	Major    string
	Agents   []cveAgent
}

type cveSync struct {
	rpc           *rpcClient
	interval      time.Duration
	client        *http.Client
	trigger       chan struct{}
	running       atomic.Bool
	lastAttemptAt atomic.Int64
	lastSuccessAt atomic.Int64
}

type cveFeedMeta struct {
	Type           string `json:"type"`
	SourceID       string `json:"source_id"`
	Name           string `json:"name"`
	Kind           string `json:"kind"`
	URL            string `json:"url"`
	Status         string `json:"status"`
	Error          string `json:"error,omitempty"`
	SyncedAt       string `json:"synced_at"`
	LastModified   string `json:"last_modified,omitempty"`
	Checksum       string `json:"checksum,omitempty"`
	AdvisoryCount  int    `json:"advisory_count"`
	MatchCount     int    `json:"match_count"`
	DurationMillis int64  `json:"duration_ms"`
	Incremental    bool   `json:"incremental,omitempty"`
}

type cveFeedAdvisory struct {
	Type        string         `json:"type"`
	CVEID       string         `json:"cve_id"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	Severity    string         `json:"severity"`
	CVSSScore   float64        `json:"cvss_score"`
	CVSSVector  string         `json:"cvss_vector"`
	Published   string         `json:"published"`
	Modified    string         `json:"modified"`
	KEV         bool           `json:"kev"`
	EPSS        float64        `json:"epss"`
	References  []cveReference `json:"references"`
	SourceID    string         `json:"source_id"`
}

type cveFeedMatch struct {
	Type               string `json:"type"`
	CVEID              string `json:"cve_id"`
	AgentID            string `json:"agent_id"`
	AppKey             string `json:"app_key"`
	PackageName        string `json:"package_name"`
	PackageVersion     string `json:"package_version"`
	PackageSource      string `json:"package_source"`
	SourcePackage      string `json:"source_package"`
	FixedVersion       string `json:"fixed_version"`
	Confidence         string `json:"confidence"`
	Evidence           string `json:"evidence"`
	SourceID           string `json:"source_id"`
	VendorStatus       string `json:"vendor_status,omitempty"`
	VendorStatusSource string `json:"vendor_status_source,omitempty"`
	VendorStatusNote   string `json:"vendor_status_note,omitempty"`
}

func newCVESync(rpc *rpcClient, interval time.Duration) *cveSync {
	return &cveSync{
		rpc:      rpc,
		interval: interval,
		client: &http.Client{
			Timeout: 15 * time.Minute,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("too many redirects")
				}
				if req.URL.Scheme != "https" {
					return errors.New("CVE feed redirect must use HTTPS")
				}
				return nil
			},
		},
		trigger: make(chan struct{}, 1),
	}
}

func (c *cveSync) Running() bool {
	return c != nil && c.running.Load()
}

func (c *cveSync) Trigger() bool {
	if c == nil || c.running.Load() {
		return false
	}
	select {
	case c.trigger <- struct{}{}:
		return true
	default:
		return false
	}
}

func (c *cveSync) Run(ctx context.Context) {
	if c == nil || c.interval <= 0 {
		return
	}
	c.runOnce(ctx)
	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.runOnce(ctx)
		case <-c.trigger:
			c.runOnce(ctx)
		}
	}
}

func cveNow() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05Z")
}

func mergeCVEAdvisory(target map[string]*cveAdvisory, incoming *cveAdvisory) {
	if incoming == nil || incoming.CVEID == "" {
		return
	}
	existing, ok := target[incoming.CVEID]
	if !ok {
		copy := *incoming
		copy.Title = cveLimit(copy.Title, 500)
		copy.Description = cveLimit(copy.Description, 16000)
		copy.CVSSVector = cveLimit(copy.CVSSVector, 255)
		copy.Published = cveLimit(copy.Published, 31)
		copy.Modified = cveLimit(copy.Modified, 31)
		target[incoming.CVEID] = &copy
		return
	}
	if strings.TrimSpace(existing.Title) == "" || existing.Title == existing.CVEID {
		if strings.TrimSpace(incoming.Title) != "" {
			existing.Title = cveLimit(incoming.Title, 500)
		}
	}
	if len(incoming.Description) > len(existing.Description) {
		existing.Description = cveLimit(incoming.Description, 16000)
	}
	if existing.Severity == "unknown" && incoming.Severity != "unknown" {
		existing.Severity = incoming.Severity
	}
	if existing.CVSSScore == 0 && incoming.CVSSScore > 0 {
		existing.CVSSScore = incoming.CVSSScore
		existing.CVSSVector = cveLimit(incoming.CVSSVector, 255)
	}
	if existing.Published == "" && incoming.Published != "" {
		existing.Published = cveLimit(incoming.Published, 31)
	}
	if existing.Modified == "" && incoming.Modified != "" {
		existing.Modified = cveLimit(incoming.Modified, 31)
	}
	if existing.SourceID == "" {
		existing.SourceID = incoming.SourceID
	}
	seen := make(map[string]bool, len(existing.References))
	for _, ref := range existing.References {
		seen[ref.URL] = true
	}
	for _, ref := range incoming.References {
		if len(existing.References) >= 50 || ref.URL == "" || seen[ref.URL] {
			continue
		}
		seen[ref.URL] = true
		existing.References = append(existing.References, ref)
	}
}

func (c *cveSync) loadAgents() ([]cveAgent, error) {
	var list struct {
		Agents []cveAgent `json:"agents"`
	}
	if err := c.rpc.callResult("agents.list", map[string]any{}, "cve-sync", &list); err != nil {
		return nil, err
	}
	agents := make([]cveAgent, 0, len(list.Agents))
	for i := range list.Agents {
		summary := list.Agents[i]
		if strings.EqualFold(summary.Status, "revoked") {
			continue
		}
		var detail struct {
			Agent cveAgent `json:"agent"`
			Apps  []cveApp `json:"apps"`
		}
		if err := c.rpc.callResult("agents.get", map[string]any{"id": summary.ID}, "cve-sync", &detail); err != nil {
			log.Printf("cve-sync: cannot read applications for agent %s: %v", summary.ID, err)
			continue
		}
		if detail.Agent.ID == "" {
			detail.Agent = summary
		}
		detail.Agent.Apps = detail.Apps
		agents = append(agents, detail.Agent)
	}
	return agents, nil
}

func ubuntuCodename(version string) string {
	codenames := map[string]string{
		"14.04": "trusty",
		"16.04": "xenial",
		"18.04": "bionic",
		"20.04": "focal",
		"22.04": "jammy",
		"24.04": "noble",
		"24.10": "oracular",
		"25.04": "plucky",
		"25.10": "questing",
		"26.04": "resolute",
		"26.10": "stonking",
	}
	return codenames[version]
}

func debianCodename(major string) string {
	codenames := map[string]string{
		"10": "buster",
		"11": "bullseye",
		"12": "bookworm",
		"13": "trixie",
	}
	return codenames[major]
}

func extractOSVersion(text string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return ""
	}
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			continue
		}
		j := i
		for j < len(text) && ((text[j] >= '0' && text[j] <= '9') || text[j] == '.') {
			j++
		}
		return strings.TrimRight(text[i:j], ".")
	}
	return ""
}

func hasSourceApps(agent *cveAgent, source string) bool {
	for i := range agent.Apps {
		if strings.EqualFold(agent.Apps[i].Source, source) {
			return true
		}
	}
	return false
}

func detectCVETarget(agent cveAgent) *cveTarget {
	if target := detectLanguageTarget(&agent); target != nil {
		return target
	}
	name := strings.ToLower(agent.OSName)
	version := extractOSVersion(agent.OSVersion)
	if version == "" {
		version = extractOSVersion(agent.OSName)
	}
	switch {
	case strings.Contains(name, "ubuntu"):
		majorMinor := version
		if len(majorMinor) > 5 {
			majorMinor = majorMinor[:5]
		}
		codename := ubuntuCodename(majorMinor)
		if codename == "" || !hasSourceApps(&agent, "deb") {
			return nil
		}
		return &cveTarget{
			SourceID: "ubuntu:" + majorMinor,
			Name:     "Ubuntu " + majorMinor + " LTS",
			Kind:     "ubuntu",
			URL:      fmt.Sprintf(cveUbuntuOVALBase, codename),
		}
	case strings.Contains(name, "kali"):
		if !hasSourceApps(&agent, "deb") {
			return nil
		}
		return &cveTarget{
			SourceID: cveKaliSourceID,
			Name:     "Kali Linux (Debian testing tracker)",
			Kind:     "kali",
			URL:      cveDebianTrackerURL,
		}
	case strings.Contains(name, "debian"):
		major := version
		if dot := strings.IndexByte(major, '.'); dot >= 0 {
			major = major[:dot]
		}
		codename := debianCodename(major)
		if codename == "" || !hasSourceApps(&agent, "deb") {
			return nil
		}
		return &cveTarget{
			SourceID: "debian:" + codename,
			Name:     "Debian " + major + " (" + codename + ")",
			Kind:     "debian",
			URL:      fmt.Sprintf(cveDebianOVALBase, codename),
		}
	case strings.Contains(name, "alpine"):
		major, minor := cveVersionParts(version)
		if major == "" || minor == "" || !hasSourceApps(&agent, "apk") {
			return nil
		}
		return &cveTarget{
			SourceID: "alpine:" + major + "." + minor,
			Name:     "Alpine Linux " + major + "." + minor + " (OSV)",
			Kind:     "alpine",
			URL:      cveAlpineOSVURL,
			Major:    "Alpine:v" + major + "." + minor,
		}
	case strings.Contains(name, "fedora"):
		major := version
		if dot := strings.IndexByte(major, '.'); dot >= 0 {
			major = major[:dot]
		}
		if major == "" || !hasSourceApps(&agent, "rpm") {
			return nil
		}
		for i := 0; i < len(major); i++ {
			if major[i] < '0' || major[i] > '9' {
				return nil
			}
		}
		return &cveTarget{
			SourceID: "fedora:" + major,
			Name:     "Fedora Linux " + major,
			Kind:     "fedora",
			Major:    major,
			URL: fmt.Sprintf(
				"https://dl.fedoraproject.org/pub/fedora/linux/updates/%s/Everything/x86_64/repodata/repomd.xml",
				major),
		}
	case strings.Contains(name, "red hat") || strings.Contains(name, "redhat") || strings.Contains(name, "rhel"):
		major := version
		if dot := strings.IndexByte(major, '.'); dot >= 0 {
			major = major[:dot]
		}
		if (major != "8" && major != "9" && major != "10") || !hasSourceApps(&agent, "rpm") {
			return nil
		}
		return &cveTarget{
			SourceID: "redhat:" + major,
			Name:     "Red Hat Enterprise Linux " + major,
			Kind:     "redhat",
			URL:      cveRedHatOSVURL,
			Major:    major,
		}
	case strings.Contains(name, "windows") ||
		strings.EqualFold(strings.TrimSpace(agent.OSFamily), cveWindowsPackageSource):
		return &cveTarget{
			SourceID: cveNVDSourceID,
			Name:     "Microsoft Windows (NVD CPE product matching)",
			Kind:     "windows",
			URL:      cveNVDAllURL,
		}
	default:
		return detectOSVExtraTarget(name, version, &agent)
	}
}

func buildCVETargets(agents []cveAgent) map[string]*cveTarget {
	targets := make(map[string]*cveTarget)
	add := func(agent cveAgent) {
		target := detectCVETarget(agent)
		if target == nil {
			return
		}
		existing, ok := targets[target.SourceID]
		if !ok {
			targets[target.SourceID] = target
			existing = target
		}
		existing.Agents = append(existing.Agents, agent)
	}
	for i := range agents {
		agent := agents[i]
		if strings.EqualFold(strings.TrimSpace(agent.OSFamily), "sbom") {
			addSBOMAgentTargets(add, agent)
			continue
		}
		add(agent)
		for _, containerAgent := range containerAgentsFor(agent) {
			add(containerAgent)
		}
	}
	return targets
}

func (c *cveSync) fetchBytes(ctx context.Context, url string, limit int64) ([]byte, string, error) {
	if !strings.HasPrefix(url, "https://") {
		return nil, "", errors.New("CVE source URL must use HTTPS")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Accept", "*/*")
	req.Header.Set("User-Agent", "cmdb-lite-cve-sync/"+version)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, "", err
	}
	if int64(len(data)) > limit {
		return nil, "", errors.New("response exceeds size limit")
	}
	return data, resp.Header.Get("Last-Modified"), nil
}

func (c *cveSync) fetchOVAL(ctx context.Context, url, sourceID, kind string, agents []cveAgent,
	advisories map[string]*cveAdvisory, matches map[string]*cveMatch, order *[]string) (string, error) {
	if !strings.HasPrefix(url, "https://") {
		return "", errors.New("CVE source URL must use HTTPS")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/x-bzip2")
	req.Header.Set("User-Agent", "cmdb-lite-cve-sync/"+version)
	resp, err := c.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	reader := io.LimitReader(resp.Body, 128<<20)
	parsed, err := parseOVAL(bzip2.NewReader(reader))
	if err != nil {
		return "", err
	}
	ovalMatchSource(parsed, sourceID, kind, agents, advisories, matches, order)
	return resp.Header.Get("Last-Modified"), nil
}

func (c *cveSync) fetchRedHatOSV(ctx context.Context, url, sourceID, major string, agents []cveAgent,
	advisories map[string]*cveAdvisory, matches map[string]*cveMatch, order *[]string,
	cache map[string][]byte) (string, string, error) {
	data, lastModified, err := cache[url], "", error(nil)
	if len(data) == 0 {
		data, lastModified, err = c.fetchBytes(ctx, url, 128<<20)
		if err != nil {
			return "", "", err
		}
		cache[url] = data
	}
	sum := sha256.Sum256(data)
	if err := osvMatchAgents(data, sourceID, major, agents, advisories, matches, order); err != nil {
		return "", "", err
	}
	return lastModified, hex.EncodeToString(sum[:]), nil
}

func (c *cveSync) fetchOSVFeed(ctx context.Context, url, sourceID, kind,
	major string, agents []cveAgent, advisories map[string]*cveAdvisory,
	matches map[string]*cveMatch, order *[]string, cache map[string][]byte) (string, string, error) {
	data, lastModified := cache[url], ""
	var err error
	if len(data) == 0 {
		limit := int64(128 << 20)
		if kind == "osvlang" {
			limit = 600 << 20
		}
		data, lastModified, err = c.fetchBytes(ctx, url, limit)
		if err != nil {
			return "", "", err
		}
		if kind != "osvlang" {
			cache[url] = data
		}
	}
	matcher, label, useBinaries := osvTargetSettings(kind, major)
	if err := osvMatchArchive(data, sourceID, agents, advisories, matches,
		order, matcher, label, useBinaries); err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(data)
	return lastModified, hex.EncodeToString(sum[:]), nil
}

func (c *cveSync) fetchKEV(ctx context.Context) (map[string]bool, string, error) {
	data, lastModified, err := c.fetchBytes(ctx, cveKEVURL, 16<<20)
	if err != nil {
		return nil, "", err
	}
	var payload struct {
		Vulnerabilities []struct {
			CVEID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, "", err
	}
	result := make(map[string]bool, len(payload.Vulnerabilities))
	for _, item := range payload.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(item.CVEID))
		if id != "" {
			result[id] = true
		}
	}
	return result, lastModified, nil
}

func (c *cveSync) fetchEPSS(ctx context.Context) (map[string]float64, string, error) {
	data, lastModified, err := c.fetchBytes(ctx, cveEPSSURL, 64<<20)
	if err != nil {
		return nil, "", err
	}
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, "", err
	}
	defer reader.Close()
	csvReader := csv.NewReader(reader)
	csvReader.Comment = '#'
	csvReader.FieldsPerRecord = -1
	result := make(map[string]float64)
	first := true
	for {
		record, err := csvReader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, "", err
		}
		if first {
			first = false
			if len(record) > 0 && strings.EqualFold(strings.TrimSpace(record[0]), "cve") {
				continue
			}
		}
		if len(record) < 2 {
			continue
		}
		id := strings.ToUpper(strings.TrimSpace(record[0]))
		if id == "" {
			continue
		}
		score, err := strconv.ParseFloat(strings.TrimSpace(record[1]), 64)
		if err != nil {
			continue
		}
		result[id] = score
	}
	return result, lastModified, nil
}

func (c *cveSync) writeAndImport(meta cveFeedMeta, advisories map[string]*cveAdvisory,
	matches map[string]*cveMatch, order []string) error {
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
			return errors.New("normalized CVE feed line is too long")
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
			if err := encode(cveFeedMatch{
				Type:               "match",
				CVEID:              match.CVEID,
				AgentID:            match.AgentID,
				AppKey:             cveLimit(match.AppKey, 255),
				PackageName:        cveLimit(match.PackageName, 255),
				PackageVersion:     cveLimit(match.PackageVersion, 255),
				PackageSource:      cveLimit(match.PackageSource, 31),
				SourcePackage:      cveLimit(match.SourcePackage, 255),
				FixedVersion:       cveLimit(match.FixedVersion, 255),
				Confidence:         cveLimit(match.Confidence, 15),
				Evidence:           cveLimit(match.Evidence, 1023),
				SourceID:           meta.SourceID,
				VendorStatus:       cveLimit(match.VendorStatus, 31),
				VendorStatusSource: cveLimit(match.VendorStatusSource, 63),
				VendorStatusNote:   cveLimit(match.VendorStatusNote, 1023),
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
	if err := c.rpc.callResult("cve.import_file", map[string]any{"path": path}, "cve-sync", &result); err != nil {
		return err
	}
	return nil
}

func (c *cveSync) importMetaOnly(sourceID, name, kind, url, status, errText, lastModified string,
	duration time.Duration) error {
	meta := cveFeedMeta{
		Type:           "meta",
		SourceID:       sourceID,
		Name:           name,
		Kind:           kind,
		URL:            url,
		Status:         status,
		Error:          cveLimit(errText, 511),
		SyncedAt:       cveNow(),
		LastModified:   lastModified,
		DurationMillis: duration.Milliseconds(),
	}
	return c.writeAndImport(meta, nil, nil, nil)
}

func (c *cveSync) finishSyncPostSteps() {
	var expired map[string]any
	if err := c.rpc.callResult("cve.expire_risks", map[string]any{},
		"cve-sync", &expired); err != nil {
		log.Printf("cve-sync: expire accepted risks failed: %v", err)
	}
	var captured map[string]any
	if err := c.rpc.callResult("cve.history_capture",
		map[string]any{"trigger": "sync"}, "cve-sync", &captured); err != nil {
		log.Printf("cve-sync: capture posture history failed: %v", err)
	}
}

func (c *cveSync) syncOnce(ctx context.Context) {
	c.running.Store(true)
	c.lastAttemptAt.Store(time.Now().Unix())
	defer c.running.Store(false)
	defer c.finishSyncPostSteps()
	startedAll := time.Now()
	agents, err := c.loadAgents()
	if err != nil {
		log.Printf("cve-sync: cannot list agents: %v", err)
		return
	}
	targets := buildCVETargets(agents)
	kev, kevModified, kevErr := c.fetchKEV(ctx)
	if kevErr != nil {
		log.Printf("cve-sync: CISA KEV fetch failed: %v", kevErr)
	}
	epss, epssModified, epssErr := c.fetchEPSS(ctx)
	if epssErr != nil {
		log.Printf("cve-sync: EPSS fetch failed: %v", epssErr)
	}
	osvCache := make(map[string][]byte)
	sourceIDs := make([]string, 0, len(targets))
	for id := range targets {
		// Windows agents are matched in one pass by syncNVDProducts using the
		// shared NVD CPE feed and their mapped OS/application products.
		if targets[id].Kind == "windows" {
			continue
		}
		sourceIDs = append(sourceIDs, id)
	}
	sort.Strings(sourceIDs)
	for _, sourceID := range sourceIDs {
		if ctx.Err() != nil {
			return
		}
		target := targets[sourceID]
		started := time.Now()
		advisories := make(map[string]*cveAdvisory)
		matches := make(map[string]*cveMatch)
		var order []string
		status := "ok"
		errText := ""
		lastModified := ""
		checksum := ""
		metaKind := target.Kind + "-oval"
		metaURL := target.URL
		switch target.Kind {
		case "ubuntu", "debian":
			lastModified, err = c.fetchOVAL(ctx, target.URL, sourceID, target.Kind,
				target.Agents, advisories, matches, &order)
		case "kali":
			metaKind = "debian-tracker-kali"
			lastModified, checksum, err = c.fetchKali(ctx, target.Agents,
				advisories, matches, &order)
		case "fedora":
			metaKind = "fedora-updateinfo"
			var infoURL string
			lastModified, checksum, infoURL, err = c.fetchFedora(ctx, target,
				target.Agents, advisories, matches, &order)
			if err == nil && infoURL != "" {
				metaURL = infoURL
			}
		case "redhat":
			metaKind = "redhat-osv"
			lastModified, checksum, err = c.fetchRedHatOSV(ctx, target.URL, sourceID,
				target.Major, target.Agents, advisories, matches, &order, osvCache)
		case "alpine", "almalinux", "rocky", "suse", "opensuse":
			metaKind = target.Kind + "-osv"
			lastModified, checksum, err = c.fetchOSVFeed(ctx, target.URL,
				sourceID, target.Kind, target.Major, target.Agents, advisories,
				matches, &order, osvCache)
		case "osvlang":
			metaKind = "language-osv"
			lastModified, checksum, err = c.fetchOSVFeed(ctx, target.URL,
				sourceID, target.Kind, target.Major, target.Agents, advisories,
				matches, &order, osvCache)
		}
		if err != nil {
			status = "error"
			errText = err.Error()
		}
		if status == "ok" {
			for id, advisory := range advisories {
				advisory.KEV = kev != nil && kev[strings.ToUpper(id)]
				advisory.EPSS = 0
				if epss != nil {
					advisory.EPSS = epss[strings.ToUpper(id)]
				}
			}
		}
		if status != "ok" {
			advisories = nil
			matches = nil
			order = nil
		}
		meta := cveFeedMeta{
			Type:           "meta",
			SourceID:       sourceID,
			Name:           target.Name,
			Kind:           metaKind,
			URL:            metaURL,
			Status:         status,
			Error:          cveLimit(errText, 511),
			SyncedAt:       cveNow(),
			LastModified:   cveLimit(lastModified, 31),
			Checksum:       cveLimit(checksum, 127),
			AdvisoryCount:  len(advisories),
			MatchCount:     len(order),
			DurationMillis: time.Since(started).Milliseconds(),
		}
		if err := c.writeAndImport(meta, advisories, matches, order); err != nil {
			log.Printf("cve-sync: import %s failed: %v", sourceID, err)
		} else {
			log.Printf("cve-sync: %s status=%s advisories=%d matches=%d duration=%s",
				sourceID, status, len(advisories), len(order), time.Since(started).Round(time.Millisecond))
		}
	}
	c.syncNVDProducts(ctx, agents, kev, epss)
	c.syncCVEList(ctx)
	c.syncOSVEnrichment(ctx)
	c.syncEUVD(ctx)
	c.syncUbuntuVendorStatuses(ctx)
	kevStatus, kevErrText := "ok", ""
	if kevErr != nil {
		kevStatus, kevErrText = "error", kevErr.Error()
	}
	if err := c.importMetaOnly("cisa-kev", "CISA Known Exploited Vulnerabilities", "kev",
		cveKEVURL, kevStatus, kevErrText, kevModified, time.Since(startedAll)); err != nil {
		log.Printf("cve-sync: import CISA KEV status failed: %v", err)
	}
	epssStatus, epssErrText := "ok", ""
	if epssErr != nil {
		epssStatus, epssErrText = "error", epssErr.Error()
	}
	if err := c.importMetaOnly("first-epss", "FIRST EPSS", "epss",
		cveEPSSURL, epssStatus, epssErrText, epssModified, time.Since(startedAll)); err != nil {
		log.Printf("cve-sync: import EPSS status failed: %v", err)
	}
	c.lastSuccessAt.Store(time.Now().Unix())
	log.Printf("cve-sync: completed in %s for %d supported source(s)",
		time.Since(startedAll).Round(time.Millisecond), len(sourceIDs))
}

func (c *cveSync) runOnce(parent context.Context) {
	if c.running.Load() {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 20*time.Minute)
	defer cancel()
	log.Printf("cve-sync: starting feed sync")
	c.syncOnce(ctx)
}
