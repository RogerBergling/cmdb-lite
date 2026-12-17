package main

import (
	"archive/zip"
	"bytes"
	"testing"
)

func TestCVEListRawURL(t *testing.T) {
	cases := []struct {
		cveID string
		want  string
		ok    bool
	}{
		{"CVE-2024-3094",
			"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2024/3xxx/CVE-2024-3094.json",
			true},
		{"CVE-2024-25522",
			"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2024/25xxx/CVE-2024-25522.json",
			true},
		{"CVE-2024-0001",
			"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2024/0xxx/CVE-2024-0001.json",
			true},
		{"NOT-A-CVE", "", false},
	}
	for _, test := range cases {
		got, ok := cveListRawURL(test.cveID)
		if ok != test.ok || got != test.want {
			t.Errorf("cveListRawURL(%q) = %q, %v; want %q, %v", test.cveID,
				got, ok, test.want, test.ok)
		}
	}
}

func TestParseCVEListRecord(t *testing.T) {
	fixture := `{
  "dataType": "CVE_RECORD",
  "dataVersion": "5.1",
  "cveMetadata": {
    "cveId": "CVE-2024-12345",
    "state": "PUBLISHED",
    "datePublished": "2024-05-01T10:00:00.000Z",
    "dateUpdated": "2024-06-01T11:00:00.000Z",
    "assignerShortName": "example"
  },
  "containers": {
    "cna": {
      "title": "Example SQL injection",
      "descriptions": [
        {"lang": "es", "value": "Descripcion"},
        {"lang": "en", "value": "A SQL injection in Example."}
      ],
      "metrics": [
        {"cvssV3_1": {
          "baseScore": 9.8,
          "baseSeverity": "CRITICAL",
          "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        }}
      ],
      "problemTypes": [
        {"descriptions": [
          {"lang": "en", "type": "CWE", "cweId": "CWE-89", "description": "SQL injection"}
        ]}
      ],
      "references": [{"url": "https://example.test/advisory"}],
      "affected": [{"vendor": "example", "product": "app",
        "cpes": ["cpe:2.3:a:example:app:*:*:*:*:*:*:*:*"]}]
    },
    "adp": [
      {
        "providerMetadata": {"shortName": "CISA-ADP",
          "dateUpdated": "2024-06-02T00:00:00.000Z"},
        "metrics": [
          {"other": {"type": "ssvc", "content": {
            "version": "2.0.3",
            "timestamp": "2024-06-02T00:00:00Z",
            "options": [
              {"Exploitation": "active"},
              {"Automatable": "yes"},
              {"Technical Impact": "total"}
            ]
          }}},
          {"other": {"type": "kev", "content": {"dateAdded": "2024-06-03"}}},
          {"cvssV3_1": {
            "baseScore": 8.0,
            "baseSeverity": "HIGH",
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
          }}
        ],
        "problemTypes": [
          {"descriptions": [
            {"lang": "en", "type": "CWE", "cweId": "CWE-89", "description": "SQL injection"}
          ]}
        ],
        "references": [{"url": "https://cisa.test/rich"}],
        "affected": [{"vendor": "example", "product": "app",
          "cpes": ["cpe:2.3:a:example:app:*:*:*:*:*:*:*:*"]}]
      }
    ]
  }
}`
	cna, cisa, hasCISA, err := parseCVEListRecord([]byte(fixture), "CVE-2024-12345")
	if err != nil {
		t.Fatal(err)
	}
	if !hasCISA || cna.Status != "ok" || cisa.Status != "ok" {
		t.Fatalf("unexpected statuses: hasCISA=%v cna=%+v cisa=%+v", hasCISA, cna, cisa)
	}
	if cna.Title != "Example SQL injection" ||
		cna.Description != "A SQL injection in Example." {
		t.Errorf("unexpected CNA text: %+v", cna)
	}
	if cna.CVSSScore != 9.8 || cna.Severity != "critical" ||
		cna.Published != "2024-05-01T10:00:00Z" {
		t.Errorf("unexpected CNA CVSS/date: %+v", cna)
	}
	if len(cna.CWE) != 1 || cna.CWE[0] != "CWE-89" ||
		len(cna.References) != 1 ||
		cna.References[0].URL != "https://example.test/advisory" {
		t.Errorf("unexpected CNA enrichment: %+v", cna)
	}
	if cisa.SSVC["exploitation"] != "active" ||
		cisa.SSVC["automatable"] != "yes" ||
		cisa.SSVC["technical_impact"] != "total" ||
		cisa.SSVC["version"] != "2.0.3" {
		t.Errorf("unexpected CISA SSVC: %+v", cisa.SSVC)
	}
	if len(cisa.CWE) != 1 || cisa.CWE[0] != "CWE-89" {
		t.Errorf("unexpected CISA CWE: %+v", cisa.CWE)
	}
	if cisa.Enrichment == nil || cisa.Enrichment["cisa_kev_adp"] != true {
		t.Errorf("unexpected CISA enrichment metadata: %+v", cisa.Enrichment)
	}
	_, cisaMiss, hasADP, err := parseCVEListRecord(
		[]byte(`{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2024-12345","state":"PUBLISHED"},"containers":{"cna":{"title":"No ADP","descriptions":[]}}}`),
		"CVE-2024-12345")
	if err != nil || hasADP || cisaMiss.Status != "not_found" {
		t.Errorf("missing ADP handling: hasADP=%v cisa=%+v err=%v", hasADP, cisaMiss, err)
	}
	_, _, _, err = parseCVEListRecord(
		[]byte(`{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2024-12345","state":"PUBLISHED"},"containers":{}}`),
		"CVE-2024-12345")
	if err != nil {
		t.Errorf("minimal record parse: %v", err)
	}
}

func TestOSVEnrichmentParsing(t *testing.T) {
	fixture := `{
  "id": "CVE-2024-23334",
  "aliases": ["GHSA-5h86-8mv2-jq9f", "PYSEC-2024-24"],
  "summary": "aiohttp directory traversal",
  "details": "A longer description of the aiohttp issue.",
  "modified": "2026-02-04T21:48:51Z",
  "published": "2024-01-29T22:31:03Z",
  "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
  "database_specific": {"cwe_ids": ["CWE-22"]},
  "references": [{"type": "ADVISORY", "url": "https://github.com/advisories/GHSA-5h86-8mv2-jq9f"}]
}`
	record, err := parseOSVEnrichment([]byte(fixture), "CVE-2024-23334")
	if err != nil {
		t.Fatal(err)
	}
	if record.Title != "aiohttp directory traversal" ||
		record.CVSSScore <= 7.0 ||
		len(record.CWE) != 1 || record.CWE[0] != "CWE-22" {
		t.Errorf("unexpected OSV enrichment: %+v", record)
	}
	if len(record.Aliases) != 2 || record.Aliases[0] != "GHSA-5h86-8mv2-jq9f" {
		t.Errorf("unexpected OSV aliases: %+v", record.Aliases)
	}
	ghsa := `{
  "ghsa_id": "GHSA-5h86-8mv2-jq9f",
  "cve_id": "CVE-2024-23334",
  "summary": "aiohttp is vulnerable to directory traversal",
  "description": "GitHub advisory details.",
  "type": "reviewed",
  "severity": "high",
  "cvss": {"score": 7.5, "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
  "cwes": [{"cwe_id": "CWE-22", "name": "Path Traversal"}],
  "references": ["https://github.com/advisories/GHSA-5h86-8mv2-jq9f"],
  "published_at": "2024-01-29T22:31:03Z",
  "updated_at": "2026-02-04T21:48:51Z",
  "github_reviewed_at": "2024-01-29T22:31:03Z",
  "withdrawn_at": null
}`
	composed, err := parseGitHubAdvisory([]byte(ghsa), "CVE-2024-23334")
	if err != nil {
		t.Fatal(err)
	}
	if composed.Title != "aiohttp is vulnerable to directory traversal" ||
		composed.Description != "GitHub advisory details." ||
		composed.Severity != "high" || composed.CVSSScore != 7.5 ||
		len(composed.CWE) != 1 || len(composed.Aliases) != 1 ||
		composed.Aliases[0] != "GHSA-5h86-8mv2-jq9f" {
		t.Errorf("unexpected GitHub advisory enrichment: %+v", composed)
	}
}

func TestEUVDParse(t *testing.T) {
	fixture := `{
  "id": "EUVD-2024-0001",
  "description": "aiohttp directory traversal detail",
  "datePublished": "Jan 29, 2024, 10:41:39 PM",
  "dateUpdated": "Feb 4, 2026, 7:22:36 PM",
  "baseScore": 5.9,
  "baseScoreVersion": "3.1",
  "baseScoreVector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
  "references": "https://example.test/a\nhttps://example.test/b",
  "aliases": "CVE-2024-23334\nGHSA-5h86-8mv2-jq9f",
  "assigner": "GitHub_M",
  "epss": 76.88,
  "enisaIdProduct": [{"product": {"name": "aiohttp",
    "vendor": {"name": "aio-libs"}}, "product_version": "< 3.9.2"}]
}`
	record, err := parseEUVDVulnerability([]byte(fixture), "CVE-2024-23334")
	if err != nil {
		t.Fatal(err)
	}
	if record.EUVDID != "EUVD-2024-0001" || record.CVSSScore != 5.9 ||
		record.Published != "2024-01-29T22:41:39Z" {
		t.Errorf("unexpected EUVD record: %+v", record)
	}
	if len(record.Aliases) != 1 || record.Aliases[0] != "GHSA-5h86-8mv2-jq9f" {
		t.Errorf("unexpected EUVD aliases: %+v", record.Aliases)
	}
	if len(record.References) != 2 || record.References[0].URL != "https://example.test/a" {
		t.Errorf("unexpected EUVD references: %+v", record.References)
	}
	if record.Enrichment["euvd_assigner"] != "GitHub_M" {
		t.Errorf("unexpected EUVD enrichment: %+v", record.Enrichment)
	}
}

func TestDetectOSVExtraTargets(t *testing.T) {
	cases := []struct {
		name    string
		version string
		wantID  string
		want    string
	}{
		{"AlmaLinux 9.4", "9.4", "almalinux:9", "9"},
		{"Rocky Linux 9.3", "9.3", "rocky:9", "9"},
		{"openSUSE Leap 15.6", "15.6", "opensuse:15.6", "openSUSE:Leap 15.6"},
		{"openSUSE Tumbleweed", "20261201", "opensuse:tumbleweed", "openSUSE:Tumbleweed"},
		{"SUSE Linux Enterprise Server 15 SP3", "15.3", "suse:15.3",
			"SUSE:Linux Enterprise Server 15 SP3"},
	}
	for _, test := range cases {
		agent := cveAgent{ID: "11111111-1111-4111-8111-111111111111",
			OSName: test.name, OSVersion: test.version,
			Apps: []cveApp{{Key: "rpm:bash:x86_64", Name: "bash", Source: "rpm"}}}
		target := detectCVETarget(agent)
		if target == nil || target.SourceID != test.wantID ||
			target.Major != test.want {
			t.Errorf("detect %q/%q = %+v, want %s/%s", test.name,
				test.version, target, test.wantID, test.want)
		}
	}
}

func buildTestZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for name, content := range files {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestOSVArchiveGenericMatching(t *testing.T) {
	archive := buildTestZip(t, map[string]string{
		"ALSA-2024-1.json": `{
  "id": "ALSA-2024-1",
  "upstream": ["CVE-2024-1111"],
  "summary": "openssl security update",
  "details": "Fixes CVE-2024-1111.",
  "published": "2024-01-01T00:00:00Z",
  "modified": "2024-01-02T00:00:00Z",
  "affected": [{"package": {"name": "openssl", "ecosystem": "AlmaLinux:9"},
    "ranges": [{"type": "ECOSYSTEM", "events": [
      {"introduced": "0"}, {"fixed": "1:3.0.1-1.el9"}]}]}]
}`,
		"ALSA-other.json": `{
  "id": "ALSA-2024-2", "upstream": ["CVE-2024-2222"], "summary": "other",
  "affected": [{"package": {"name": "openssl", "ecosystem": "AlmaLinux:8"},
    "ranges": [{"type": "ECOSYSTEM", "events": [
      {"introduced": "0"}, {"fixed": "1:3.0.1-1.el8"}]}]}]
}`,
		"SUSE-2024-1.json": `{
  "id": "SUSE-2024-1",
  "related": ["CVE-2024-3333"],
  "summary": "SUSE openssl update",
  "affected": [{
    "package": {"name": "openssl-src",
      "ecosystem": "SUSE:Linux Enterprise Server 15 SP3"},
    "ranges": [{"type": "ECOSYSTEM", "events": [
      {"introduced": "0"}, {"fixed": "3.0.1-150300.3.1"}]}],
    "ecosystem_specific": {"binaries": {"openssl": "3.0.1-150300.3.1"}}
  }, {
    "package": {"name": "openssl-src",
      "ecosystem": "SUSE:Linux Enterprise Server 15 SP4"},
    "ranges": [{"type": "ECOSYSTEM", "events": [
      {"introduced": "0"}, {"fixed": "3.0.1-150400.3.1"}]}],
    "ecosystem_specific": {"binaries": {"openssl": "3.0.1-150400.3.1"}}
  }]
}`,
	})
	almaAgent := cveAgent{ID: "11111111-1111-4111-8111-111111111111",
		OSName: "AlmaLinux 9.4", OSVersion: "9.4",
		Apps: []cveApp{{Key: "rpm:openssl:x86_64", Name: "openssl",
			Version: "1:3.0.0-1.el9", Source: "rpm"}}}
	almaAdvisories := make(map[string]*cveAdvisory)
	almaMatches := make(map[string]*cveMatch)
	var almaOrder []string
	matcher, label, useBinaries := osvTargetSettings("almalinux", "9")
	if err := osvMatchArchive(archive, "almalinux:9", []cveAgent{almaAgent},
		almaAdvisories, almaMatches, &almaOrder, matcher, label, useBinaries); err != nil {
		t.Fatal(err)
	}
	if len(almaOrder) != 1 || almaMatches[almaOrder[0]].CVEID != "CVE-2024-1111" ||
		almaMatches[almaOrder[0]].FixedVersion != "1:3.0.1-1.el9" ||
		almaMatches[almaOrder[0]].SourceID != "almalinux:9" {
		t.Errorf("unexpected AlmaLinux matches: %+v", almaMatches)
	}
	if almaAdvisories["CVE-2024-1111"] == nil {
		t.Error("missing AlmaLinux advisory")
	}
	suseAgent := cveAgent{ID: "22222222-2222-4222-8222-222222222222",
		OSName: "SUSE Linux Enterprise Server 15 SP3", OSVersion: "15.3",
		Apps: []cveApp{{Key: "rpm:openssl:x86_64", Name: "openssl",
			Version: "3.0.0-150300.3.1", Source: "rpm"}}}
	suseAdvisories := make(map[string]*cveAdvisory)
	suseMatches := make(map[string]*cveMatch)
	var suseOrder []string
	matcher, label, useBinaries = osvTargetSettings("suse",
		"SUSE:Linux Enterprise Server 15 SP3")
	if err := osvMatchArchive(archive, "suse:15.3", []cveAgent{suseAgent},
		suseAdvisories, suseMatches, &suseOrder, matcher, label, useBinaries); err != nil {
		t.Fatal(err)
	}
	if len(suseOrder) != 1 || suseMatches[suseOrder[0]].CVEID != "CVE-2024-3333" ||
		suseMatches[suseOrder[0]].FixedVersion != "3.0.1-150300.3.1" ||
		suseMatches[suseOrder[0]].SourceID != "suse:15.3" {
		t.Errorf("unexpected SUSE matches: %+v", suseMatches)
	}
}

func TestProductAliases(t *testing.T) {
	cases := []struct {
		name    string
		attrs   map[string]string
		vendor  string
		product string
		version string
		state   int
	}{
		{
			name: "unifi UDM auto alias",
			attrs: map[string]string{"vendor": "Ubiquiti Networks",
				"model": "UniFi UDM Dream Machine", "firmware": "1.12.22"},
			vendor: "ui", product: "unifi_dream_machine_firmware",
			version: "1.12.22", state: 2,
		},
		{
			name: "unifi UDM Pro alias",
			attrs: map[string]string{"vendor": "Ubiquiti",
				"model": "UniFi Dream Machine Pro", "firmware": "v3.2.12"},
			vendor: "ui", product: "unifi_dream_machine_pro_firmware",
			version: "3.2.12", state: 2,
		},
		{
			name: "opnsense Deciso alias",
			attrs: map[string]string{"vendor": "Deciso", "model": "OPNsense",
				"version": "24.7.1"},
			vendor: "opnsense", product: "opnsense",
			version: "24.7.1", state: 2,
		},
		{
			name: "opnsense opensense spelling alias",
			attrs: map[string]string{"vendor": "OpenSense",
				"product": "OPNsense Firewall", "firmware": "25.1"},
			vendor: "opnsense", product: "opnsense",
			version: "25.1", state: 2,
		},
		{
			name: "explicit CPE not aliased",
			attrs: map[string]string{
				"cpe": "cpe:2.3:o:ui:unifi_dream_machine_firmware:1.12.22:*:*:*:*:*:*:*"},
			vendor: "ui", product: "unifi_dream_machine_firmware",
			version: "1.12.22", state: 2,
		},
		{
			name: "explicit cpe vendor canonical",
			attrs: map[string]string{"cpe_vendor": "ui",
				"model": "UniFi UDM Dream Machine", "version": "1.12.22"},
			vendor: "ui", product: "unifi_dream_machine_firmware",
			version: "1.12.22", state: 2,
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			ci := cveCI{ID: "11111111-1111-4111-8111-111111111111", Attributes: test.attrs}
			mapping, state, _ := ciProductMappingFor(&ci)
			if state != test.state || mapping.Vendor != test.vendor ||
				mapping.Product != test.product || mapping.Version != test.version {
				t.Fatalf("mapping = %+v state=%d, want %s/%s %s state=%d",
					mapping, state, test.vendor, test.product, test.version,
					test.state)
			}
		})
	}
	// Alias-mapped product must match NVD CPE criteria for the UDM firmware.
	mappings := []cveProductMapping{{CIID: "11111111-1111-4111-8111-111111111111",
		Vendor: "ui", Product: "unifi_dream_machine_firmware", Version: "1.12.22",
		Key: "ui:unifi_dream_machine_firmware:1.12.22"}}
	feed := `{"cve_items":[{"id":"CVE-2026-34908","vulnStatus":"Analyzed",
      "descriptions":[{"lang":"en","value":"UniFi UDM issue."}],
      "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,
        "criteria":"cpe:2.3:o:ui:unifi_dream_machine_firmware:*:*:*:*:*:*:*:*",
        "versionStartIncluding":"1.0.0","versionEndExcluding":"1.12.23"}]}]}]}]}`
	advisories := make(map[string]*cveAdvisory)
	matches := make(map[string]*cveProductMatch)
	var order []string
	var scope []string
	if err := parseNVDFeed(compressXZForTest(t, []byte(feed)), mappings, false,
		"nvd-cpe", advisories, matches, &order, &scope); err != nil {
		t.Fatal(err)
	}
	if len(order) != 1 || matches[order[0]].CVEID != "CVE-2026-34908" {
		t.Errorf("UDM alias did not match NVD CPE: %v", order)
	}
}
