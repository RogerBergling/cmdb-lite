package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

func TestFedoraUpdateInfoMatching(t *testing.T) {
	fixture := `<?xml version="1.0" encoding="UTF-8"?>
<updates>
  <update from="updates@fedoraproject.org" status="stable" type="security" version="2.0">
    <id>FEDORA-2026-test1</id>
    <title>openssl-3.0.0-1.fc43</title>
    <issued date="2026-01-02 03:04:05"/>
    <updated date="2026-01-03 04:05:06"/>
    <severity>Important</severity>
    <summary>openssl security update</summary>
    <description>Fixes CVE-2024-1111 in OpenSSL.</description>
    <references>
      <reference href="https://bugzilla.redhat.com/show_bug.cgi?id=1" id="1" type="bugzilla" title="CVE-2024-2222 openssl flaw [fedora-all]"/>
    </references>
    <pkglist>
      <collection short="F43">
        <name>Fedora 43</name>
        <package name="openssl" version="3.0.0" release="1.fc43" epoch="0" arch="x86_64"/>
        <package name="openssl-devel" version="3.0.0" release="1.fc43" epoch="0" arch="x86_64"/>
        <package name="openssl" version="3.0.0" release="1.fc43" epoch="0" arch="src"/>
      </collection>
    </pkglist>
  </update>
  <update from="updates@fedoraproject.org" status="stable" type="bugfix" version="2.0">
    <id>FEDORA-2026-bugfix</id>
    <title>openssl-3.0.0-2.fc43</title>
    <description>CVE-2024-9999 in a bugfix update.</description>
    <pkglist><collection><package name="openssl" version="3.0.0" release="2.fc43" epoch="0" arch="x86_64"/></collection></pkglist>
  </update>
</updates>`
	agent := cveAgent{
		ID: "11111111-1111-4111-8111-111111111111", OSName: "Fedora Linux 43",
		OSVersion: "43",
		Apps: []cveApp{
			{Key: "rpm:openssl:x86_64", Name: "openssl", Version: "3.0.0-0.fc43", Source: "rpm"},
		},
	}
	advisories := make(map[string]*cveAdvisory)
	matches := make(map[string]*cveMatch)
	var order []string
	if err := fedoraMatchUpdateInfo(strings.NewReader(fixture), "fedora:43",
		[]cveAgent{agent}, advisories, matches, &order); err != nil {
		t.Fatal(err)
	}
	if len(order) != 2 || len(advisories) != 2 {
		t.Fatalf("order=%v advisories=%v", order, advisories)
	}
	for _, key := range order {
		match := matches[key]
		if match.FixedVersion != "3.0.0-1.fc43" || match.Confidence != "high" ||
			match.PackageSource != "rpm" || match.PackageName != "openssl" {
			t.Errorf("unexpected Fedora match: %+v", match)
		}
		if match.CVEID != "CVE-2024-1111" && match.CVEID != "CVE-2024-2222" {
			t.Errorf("unexpected Fedora CVE: %+v", match)
		}
		if advisories[match.CVEID].Severity != "high" {
			t.Errorf("severity = %q, want high", advisories[match.CVEID].Severity)
		}
	}
	agent.Apps[0].Version = "3.0.0-1.fc43"
	matches = make(map[string]*cveMatch)
	order = nil
	advisories = make(map[string]*cveAdvisory)
	if err := fedoraMatchUpdateInfo(strings.NewReader(fixture), "fedora:43",
		[]cveAgent{agent}, advisories, matches, &order); err != nil {
		t.Fatal(err)
	}
	if len(order) != 0 {
		t.Errorf("fixed RPM matched: %v", order)
	}
}

func TestFedoraUpdateInfoURLResolution(t *testing.T) {
	repo := "https://dl.fedoraproject.org/pub/fedora/linux/updates/45/Everything/x86_64/repodata/repomd.xml"
	got, err := resolveFedoraUpdateInfoURL(repo,
		"repodata/0123abcd-updateinfo.xml.zst")
	if err != nil {
		t.Fatal(err)
	}
	want := "https://dl.fedoraproject.org/pub/fedora/linux/updates/45/Everything/x86_64/repodata/0123abcd-updateinfo.xml.zst"
	if got != want {
		t.Fatalf("resolved URL = %q, want %q", got, want)
	}
	if _, err := resolveFedoraUpdateInfoURL(repo,
		"http://example.test/updateinfo.xml.zst"); err == nil {
		t.Error("insecure resolved URL should be rejected")
	}
}

func TestKaliTrackerMatching(t *testing.T) {
	fixture := `{
  "openssl": {
    "CVE-2024-1111": {
      "description": "Fixed vulnerability in openssl.",
      "releases": {
        "forky": {"status": "resolved", "fixed_version": "3.0.0-2", "urgency": "high"}
      }
    },
    "CVE-2024-2222": {
      "description": "Open vulnerability in openssl.",
      "releases": {
        "forky": {"status": "open", "urgency": "low"}
      }
    },
    "CVE-2024-3333": {
      "description": "Not affected.",
      "releases": {
        "forky": {"status": "resolved", "fixed_version": "0", "urgency": "unimportant"}
      }
    },
    "CVE-2024-4444": {
      "description": "Undetermined.",
      "releases": {
        "forky": {"status": "undetermined"}
      }
    }
  },
  "bash": {
    "CVE-2024-5555": {
      "description": "Bash issue.",
      "releases": {
        "forky": {"status": "resolved", "fixed_version": "5.3-4", "urgency": "medium"}
      }
    }
  }
}`
	agent := cveAgent{
		ID:     "22222222-2222-4222-8222-222222222222",
		OSName: "Kali GNU/Linux Rolling", OSVersion: "2026.3",
		Apps: []cveApp{{
			Key: "deb:libssl3:amd64", Name: "libssl3", Version: "3.0.0-1",
			Source: "deb", SourcePackage: "openssl", SourceVersion: "3.0.0-1",
		}},
	}
	advisories := make(map[string]*cveAdvisory)
	matches := make(map[string]*cveMatch)
	var order []string
	if err := kaliMatchTrackerJSON([]byte(fixture), []cveAgent{agent},
		advisories, matches, &order); err != nil {
		t.Fatal(err)
	}
	if len(order) != 2 || len(advisories) != 2 {
		t.Fatalf("order=%v advisories=%v", order, advisories)
	}
	byCVE := make(map[string]*cveMatch)
	for _, key := range order {
		byCVE[matches[key].CVEID] = matches[key]
	}
	fixed := byCVE["CVE-2024-1111"]
	if fixed == nil || fixed.FixedVersion != "3.0.0-2" ||
		fixed.Confidence != "high" || fixed.PackageName != "openssl" ||
		fixed.PackageSource != "deb" || fixed.SourcePackage != "openssl" {
		t.Errorf("unexpected fixed Kali match: %+v", fixed)
	}
	open := byCVE["CVE-2024-2222"]
	if open == nil || open.FixedVersion != "" || open.Confidence != "medium" {
		t.Errorf("unexpected open Kali match: %+v", open)
	}
	if byCVE["CVE-2024-3333"] != nil || byCVE["CVE-2024-4444"] != nil {
		t.Errorf("not-affected/undetermined matched: %v", byCVE)
	}
	if advisories["CVE-2024-1111"].Severity != "high" {
		t.Errorf("severity = %q", advisories["CVE-2024-1111"].Severity)
	}
	agent.Apps[0].SourceVersion = "3.0.0-2"
	agent.Apps[0].Version = "3.0.0-2"
	matches = make(map[string]*cveMatch)
	order = nil
	advisories = make(map[string]*cveAdvisory)
	if err := kaliMatchTrackerJSON([]byte(fixture), []cveAgent{agent},
		advisories, matches, &order); err != nil {
		t.Fatal(err)
	}
	if len(order) != 1 || matches[order[0]].CVEID != "CVE-2024-2222" {
		t.Errorf("expected only open CVE for fixed version: %v", order)
	}
}

func TestCIProductMapping(t *testing.T) {
	tests := []struct {
		name    string
		ci      cveCI
		state   int
		vendor  string
		product string
		version string
	}{
		{
			name: "automatic vendor model firmware",
			ci: cveCI{ID: "11111111-1111-4111-8111-111111111111", Attributes: map[string]string{
				"vendor": "Acme Networks", "model": "Edge 1000", "firmware": "v1.2.3",
			}},
			state: 2, vendor: "acme_networks", product: "edge_1000", version: "1.2.3",
		},
		{
			name: "explicit cpe",
			ci: cveCI{ID: "11111111-1111-4111-8111-111111111111", Attributes: map[string]string{
				"cpe": "cpe:2.3:a:apache:http_server:2.4.50:*:*:*:*:*:*:*",
			}},
			state: 2, vendor: "apache", product: "http_server", version: "2.4.50",
		},
		{
			name: "explicit cpe with wildcard version",
			ci: cveCI{ID: "11111111-1111-4111-8111-111111111111", Attributes: map[string]string{
				"cpe": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", "version": "2.4.58",
			}},
			state: 2, vendor: "apache", product: "http_server", version: "2.4.58",
		},
		{
			name: "partial missing version",
			ci: cveCI{ID: "11111111-1111-4111-8111-111111111111", Attributes: map[string]string{
				"vendor": "Acme", "model": "Switch",
			}},
			state: 1,
		},
		{
			name: "none",
			ci: cveCI{ID: "11111111-1111-4111-8111-111111111111", Attributes: map[string]string{
				"os_version": "12",
			}},
			state: 0,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mapping, state, _ := ciProductMappingFor(&test.ci)
			if state != test.state {
				t.Fatalf("state = %d, want %d", state, test.state)
			}
			if state == 2 {
				if mapping.Vendor != test.vendor || mapping.Product != test.product ||
					mapping.Version != test.version {
					t.Fatalf("mapping = %+v, want %s/%s %s", mapping,
						test.vendor, test.product, test.version)
				}
			}
		})
	}
}

func compressXZForTest(t *testing.T, data []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer, err := xz.NewWriter(&buffer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestNVDProductMatching(t *testing.T) {
	feed := map[string]any{
		"cve_items": []any{
			map[string]any{
				"id": "CVE-2024-1000", "vulnStatus": "Analyzed",
				"published": "2024-01-01T00:00:00.000", "lastModified": "2024-02-01T00:00:00.000",
				"descriptions": []any{map[string]any{"lang": "en", "value": "Apache HTTP Server range issue."}},
				"metrics": map[string]any{"cvssMetricV31": []any{map[string]any{
					"type": "Primary",
					"cvssData": map[string]any{
						"baseScore": 9.8, "baseSeverity": "CRITICAL",
						"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
					},
				}}},
				"references": []any{map[string]any{"url": "https://httpd.apache.org/security"}},
				"configurations": []any{map[string]any{"nodes": []any{map[string]any{
					"operator": "OR",
					"cpeMatch": []any{map[string]any{
						"vulnerable":            true,
						"criteria":              "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
						"versionStartIncluding": "2.4.0",
						"versionEndExcluding":   "2.4.58",
					}},
				}}}},
			},
			map[string]any{
				"id": "CVE-2024-2000", "vulnStatus": "Analyzed",
				"descriptions": []any{map[string]any{"lang": "en", "value": "Acme exact version issue."}},
				"configurations": []any{map[string]any{"nodes": []any{map[string]any{
					"cpeMatch": []any{map[string]any{
						"vulnerable": true,
						"criteria":   "cpe:2.3:a:acme:widget:1.2.3:*:*:*:*:*:*:*",
					}},
				}}}},
			},
			map[string]any{
				"id": "CVE-2024-3000", "vulnStatus": "Rejected",
				"configurations": []any{map[string]any{"nodes": []any{map[string]any{
					"cpeMatch": []any{map[string]any{
						"vulnerable": true,
						"criteria":   "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
					}},
				}}}},
			},
		},
	}
	raw, err := json.Marshal(feed)
	if err != nil {
		t.Fatal(err)
	}
	mappings := []cveProductMapping{
		{CIID: "11111111-1111-4111-8111-111111111111", Vendor: "apache",
			Product: "http_server", Version: "2.4.50", Key: "apache:http_server:2.4.50"},
		{CIID: "22222222-2222-4222-8222-222222222222", Vendor: "apache",
			Product: "http_server", Version: "2.4.58", Key: "apache:http_server:2.4.58"},
		{CIID: "33333333-3333-4333-8333-333333333333", Vendor: "acme",
			Product: "widget", Version: "1.2.3", Key: "acme:widget:1.2.3"},
	}
	advisories := make(map[string]*cveAdvisory)
	matches := make(map[string]*cveProductMatch)
	var order []string
	var scope []string
	if err := parseNVDFeed(compressXZForTest(t, raw), mappings, true,
		"nvd-cpe", advisories, matches, &order, &scope); err != nil {
		t.Fatal(err)
	}
	if len(order) != 2 || len(advisories) != 2 {
		t.Fatalf("order=%v advisories=%v", order, advisories)
	}
	if len(scope) != 3 {
		t.Errorf("scope = %v, want all 3 CVE IDs", scope)
	}
	byCVE := make(map[string]*cveProductMatch)
	for _, key := range order {
		match := matches[key]
		byCVE[match.CVEID] = match
	}
	httpd := byCVE["CVE-2024-1000"]
	if httpd == nil || httpd.CIID != "11111111-1111-4111-8111-111111111111" ||
		httpd.Confidence != "high" || httpd.ProductVendor != "apache" ||
		httpd.ProductName != "http_server" || httpd.ProductVersion != "2.4.50" {
		t.Errorf("unexpected NVD range match: %+v", httpd)
	}
	if byCVE["CVE-2024-1000"].CIID == "22222222-2222-4222-8222-222222222222" {
		t.Errorf("patched product version matched")
	}
	widget := byCVE["CVE-2024-2000"]
	if widget == nil || widget.CIID != "33333333-3333-4333-8333-333333333333" ||
		widget.Confidence != "high" || widget.ProductVersion != "1.2.3" {
		t.Errorf("unexpected NVD exact match: %+v", widget)
	}
	if advisories["CVE-2024-1000"] == nil ||
		advisories["CVE-2024-1000"].Severity != "critical" ||
		advisories["CVE-2024-1000"].CVSSScore != 9.8 {
		t.Errorf("unexpected NVD advisory: %+v", advisories["CVE-2024-1000"])
	}
	if len(scope) > 0 && scope[1] != "CVE-2024-2000" {
		t.Errorf("unexpected incremental scope: %v", scope)
	}
}

func TestNVDVersionRanges(t *testing.T) {
	match := &nvdCPEMatch{
		VersionStartIncluding: "2.4.0",
		VersionEndExcluding:   "2.4.58",
	}
	if ok, _, _ := nvdVersionRangeMatches("2.4.50", match, "*"); !ok {
		t.Error("2.4.50 should match")
	}
	if ok, _, _ := nvdVersionRangeMatches("2.4.58", match, "*"); ok {
		t.Error("2.4.58 should not match end-excluding")
	}
	if ok, _, _ := nvdVersionRangeMatches("2.4.0", match, "*"); !ok {
		t.Error("2.4.0 should match start-including")
	}
	exact := &nvdCPEMatch{}
	if ok, _, detail := nvdVersionRangeMatches("1.2.3", exact, "1.2.3"); !ok ||
		detail != "version 1.2.3" {
		t.Errorf("exact version match = %v %q, want true version 1.2.3", ok, detail)
	}
	if ok, _, _ := nvdVersionRangeMatches("1.2.4", exact, "1.2.3"); ok {
		t.Error("different exact version should not match")
	}
	anyMatch := &nvdCPEMatch{}
	if ok, confidence, _ := nvdVersionRangeMatches("1.0", anyMatch, "*"); !ok ||
		confidence != "medium" {
		t.Errorf("wildcard match = %v %q", ok, confidence)
	}
}

func TestNVDSyncDecision(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	one := []cveProductMapping{{
		CIID: "11111111-1111-4111-8111-111111111111", Vendor: "apache",
		Product: "http_server", Version: "2.4.50",
	}}
	two := append([]cveProductMapping{}, one...)
	two = append(two, cveProductMapping{
		CIID: "22222222-2222-4222-8222-222222222222", Vendor: "acme",
		Product: "edge_1000", Version: "1.2.3",
	})
	fingerprintOne := productMappingFingerprint(one)
	fingerprintTwo := productMappingFingerprint(two)
	if fingerprintOne == "" || fingerprintOne == fingerprintTwo {
		t.Fatalf("fingerprints not distinct: %q %q", fingerprintOne,
			fingerprintTwo)
	}
	previous := &cveSourceState{
		ID: "nvd-cpe", Status: "ok", Checksum: fingerprintOne,
		LastSyncAt: now.Add(-time.Hour).Format(time.RFC3339),
	}
	if nvdSyncNeedsFull(previous, fingerprintOne, now) {
		t.Error("unchanged recent mapping should use incremental feed")
	}
	if !nvdSyncNeedsFull(previous, fingerprintTwo, now) {
		t.Error("changed mapping fingerprint should force full feed")
	}
	old := *previous
	old.LastSyncAt = now.Add(-6*24*time.Hour - time.Minute).Format(time.RFC3339)
	if !nvdSyncNeedsFull(&old, fingerprintOne, now) {
		t.Error("sync older than 6 days should force full feed")
	}
	failed := *previous
	failed.Status = "error"
	if !nvdSyncNeedsFull(&failed, fingerprintOne, now) {
		t.Error("previous error state should force full feed")
	}
	if !nvdSyncNeedsFull(nil, fingerprintOne, now) {
		t.Error("missing previous state should force full feed")
	}
}

func TestOptionalLiveNewFeeds(t *testing.T) {
	if path := os.Getenv("CMDB_TEST_FEDORA_UPDATEINFO"); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		zr, err := zstd.NewReader(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		agent := cveAgent{ID: "11111111-1111-4111-8111-111111111111",
			OSName: "Fedora Linux 45", OSVersion: "45",
			Apps: []cveApp{
				{Key: "rpm:httpd:x86_64", Name: "httpd", Version: "0:2.4.0-1.fc45", Source: "rpm"},
				{Key: "rpm:openssl:x86_64", Name: "openssl", Version: "0:0.1-1.fc45", Source: "rpm"},
			}}
		advisories := make(map[string]*cveAdvisory)
		matches := make(map[string]*cveMatch)
		var order []string
		if err := fedoraMatchUpdateInfo(zr, "fedora:45", []cveAgent{agent},
			advisories, matches, &order); err != nil {
			zr.Close()
			t.Fatal(err)
		}
		zr.Close()
		t.Logf("fedora live matches=%d advisories=%d", len(order), len(advisories))
		if len(order) == 0 {
			t.Error("expected Fedora live matches")
		}
	}
	if path := os.Getenv("CMDB_TEST_KALI_TRACKER"); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		agent := cveAgent{ID: "22222222-2222-4222-8222-222222222222",
			OSName: "Kali GNU/Linux Rolling", OSVersion: "2026.3",
			Apps: []cveApp{
				{Key: "deb:openssl:amd64", Name: "openssl", Version: "3.6.5-2",
					Source: "deb", SourcePackage: "openssl", SourceVersion: "3.6.5-2"},
			}}
		advisories := make(map[string]*cveAdvisory)
		matches := make(map[string]*cveMatch)
		var order []string
		if err := kaliMatchTrackerJSON(data, []cveAgent{agent}, advisories,
			matches, &order); err != nil {
			t.Fatal(err)
		}
		t.Logf("kali live matches=%d advisories=%d", len(order), len(advisories))
	}
	if path := os.Getenv("CMDB_TEST_NVD_FEED"); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		mappings := []cveProductMapping{
			{CIID: "11111111-1111-4111-8111-111111111111", Vendor: "apache",
				Product: "http_server", Version: "2.4.50", Key: "apache:http_server:2.4.50"},
		}
		advisories := make(map[string]*cveAdvisory)
		matches := make(map[string]*cveProductMatch)
		var order []string
		var scope []string
		if err := parseNVDFeed(data, mappings, false, "nvd-cpe",
			advisories, matches, &order, &scope); err != nil {
			t.Fatal(err)
		}
		t.Logf("nvd live matches=%d advisories=%d", len(order), len(advisories))
		if len(order) == 0 {
			t.Error("expected NVD live matches")
		}
	}
}
