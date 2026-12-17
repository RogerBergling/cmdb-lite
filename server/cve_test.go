package main

import (
	"archive/zip"
	"bytes"
	"compress/bzip2"
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestCompareDebianVersion(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0", "1.0-1", -1},
		{"1.0-1", "1.0-2", -1},
		{"1.0~rc1", "1.0", -1},
		{"2.47-1ubuntu0.24.04.1", "2.47-1ubuntu0.24.04.2", -1},
		{"1:1.0", "2.0", 1},
		{"1.0+deb12u2", "1.0+deb12u1", 1},
		{"3.0.10-1ubuntu4", "3.0.10-1ubuntu2.1", 1},
	}
	for _, test := range tests {
		got := compareDebianVersion(test.a, test.b)
		if (got < 0 && test.want >= 0) || (got > 0 && test.want <= 0) ||
			(got == 0 && test.want != 0) {
			t.Errorf("compareDebianVersion(%q, %q) = %d, want sign %d", test.a, test.b, got, test.want)
		}
	}
}

func TestCompareRPMVersion(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"1.0-1", "1.0-1", 0},
		{"1.0", "1.0-1", -1},
		{"1.0~rc1", "1.0", -1},
		{"1.0^git1", "1.0", 1},
		{"2:3.0.7-27.el9_4", "1:3.0.7-28.el9_4", 1},
		{"0:0.1.35-1.el9pc", "0:0.1.35-1.el9", 1},
		{"1.10", "1.9", 1},
	}
	for _, test := range tests {
		got := compareRPMVersion(test.a, test.b)
		if (got < 0 && test.want >= 0) || (got > 0 && test.want <= 0) ||
			(got == 0 && test.want != 0) {
			t.Errorf("compareRPMVersion(%q, %q) = %d, want sign %d", test.a, test.b, got, test.want)
		}
	}
}

func TestCVSSV3Score(t *testing.T) {
	cases := map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H": 7.5,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N": 2.2,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N": 9.6,
	}
	for vector, want := range cases {
		if got := cvssV3Score(vector); got != want {
			t.Errorf("cvssV3Score(%q) = %v, want %v", vector, got, want)
		}
	}
}

func TestParseAndMatchOVAL(t *testing.T) {
	const fixture = `<?xml version="1.0" encoding="UTF-8"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:linux-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux" xmlns:oval="http://oval.mitre.org/XMLSchema/oval-common-5">
  <generator><oval:timestamp>2026-12-17T00:00:00Z</oval:timestamp></generator>
  <definitions>
    <definition id="oval:ubuntu:def:1" class="vulnerability" version="1">
      <metadata>
        <title>CVE-2024-0001 on Ubuntu 24.04 LTS - high</title>
        <affected family="unix"><platform>Ubuntu 24.04 LTS</platform></affected>
        <reference source="CVE" ref_id="CVE-2024-0001" ref_url="https://www.cve.org/CVERecord?id=CVE-2024-0001"/>
        <description>OpenSSL test vulnerability.</description>
        <advisory from="security@ubuntu.com">
          <severity>High</severity>
          <public_date>2026-01-02T00:00:00Z</public_date>
          <cve href="https://ubuntu.com/security/CVE-2024-0001" priority="high" public="20260102" cvss_score="8.8" cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" cvss_severity="high">CVE-2024-0001</cve>
        </advisory>
      </metadata>
      <criteria>
        <criterion test_ref="oval:ubuntu:tst:1" comment="openssl source package in noble"/>
      </criteria>
    </definition>
    <definition id="oval:debian:def:1" class="vulnerability" version="1">
      <metadata>
        <title>CVE-2024-0002 glibc</title>
        <affected family="unix"><platform>Debian GNU/Linux 12</platform><product>glibc</product></affected>
        <reference source="CVE" ref_id="CVE-2024-0002" ref_url="https://www.cve.org/CVERecord?id=CVE-2024-0002"/>
        <description>glibc test vulnerability.</description>
      </metadata>
      <criteria>
        <criteria operator="OR">
          <criterion test_ref="oval:debian:tst:1" comment="glibc DPKG is earlier than 2.36-9+deb12u4"/>
        </criteria>
      </criteria>
    </definition>
    <definition id="oval:ubuntu:def:100" class="inventory" version="1">
      <metadata><title>Ubuntu 24.04 installed</title></metadata>
      <criteria><criterion test_ref="oval:ubuntu:tst:inventory"/></criteria>
    </definition>
  </definitions>
  <tests>
    <linux-def:dpkginfo_test id="oval:ubuntu:tst:1" version="1">
      <linux-def:object object_ref="oval:ubuntu:obj:1"/>
      <linux-def:state state_ref="oval:ubuntu:ste:1"/>
    </linux-def:dpkginfo_test>
    <linux-def:dpkginfo_test id="oval:debian:tst:1" version="1">
      <linux-def:object object_ref="oval:debian:obj:1"/>
      <linux-def:state state_ref="oval:debian:ste:1"/>
    </linux-def:dpkginfo_test>
  </tests>
  <objects>
    <linux-def:dpkginfo_object id="oval:ubuntu:obj:1" version="1">
      <linux-def:name var_ref="oval:ubuntu:var:1" var_check="at least one"/>
    </linux-def:dpkginfo_object>
    <linux-def:dpkginfo_object id="oval:debian:obj:1" version="1">
      <linux-def:name>glibc</linux-def:name>
    </linux-def:dpkginfo_object>
  </objects>
  <states>
    <linux-def:dpkginfo_state id="oval:ubuntu:ste:1" version="1">
      <linux-def:evr datatype="debian_evr_string" operation="less than">3.0.2-0ubuntu1.15</linux-def:evr>
    </linux-def:dpkginfo_state>
    <linux-def:dpkginfo_state id="oval:debian:ste:1" version="1">
      <linux-def:evr datatype="debian_evr_string" operation="less than">0:2.36-9+deb12u4</linux-def:evr>
    </linux-def:dpkginfo_state>
  </states>
  <variables>
    <constant_variable id="oval:ubuntu:var:1" version="1" datatype="string">
      <value>openssl</value>
      <value>libssl3</value>
    </constant_variable>
  </variables>
</oval_definitions>`
	parsed, err := parseOVAL(strings.NewReader(fixture))
	if err != nil {
		t.Fatalf("parseOVAL: %v", err)
	}
	ubuntuAgent := cveAgent{
		ID: "11111111-1111-4111-8111-111111111111", OSName: "Ubuntu 24.04.1 LTS", OSVersion: "24.04",
		Apps: []cveApp{
			{Key: "deb:openssl:amd64", Name: "openssl", Version: "3.0.2-0ubuntu1.14", Source: "deb"},
			{Key: "deb:bash:amd64", Name: "bash", Version: "5.2-2", Source: "deb"},
		},
	}
	advisories := make(map[string]*cveAdvisory)
	matches := make(map[string]*cveMatch)
	var order []string
	ovalMatchSource(parsed, "ubuntu:24.04", "ubuntu", []cveAgent{ubuntuAgent},
		advisories, matches, &order)
	if len(order) != 1 {
		t.Fatalf("ubuntu matches = %d, want 1 (%v)", len(order), order)
	}
	match := matches[order[0]]
	if match.CVEID != "CVE-2024-0001" || match.FixedVersion != "3.0.2-0ubuntu1.15" ||
		match.Confidence != "high" || match.PackageName != "openssl" {
		t.Errorf("unexpected ubuntu match: %+v", match)
	}
	if adv := advisories["CVE-2024-0001"]; adv == nil || adv.Severity != "high" ||
		adv.CVSSScore != 8.8 || adv.Title == "" || adv.Description == "" {
		t.Errorf("unexpected ubuntu advisory: %+v", adv)
	}

	debianAgent := cveAgent{
		ID: "22222222-2222-4222-8222-222222222222", OSName: "Debian GNU/Linux 12 (bookworm)", OSVersion: "12",
		Apps: []cveApp{
			{Key: "deb:libc6:amd64", Name: "libc6", Version: "2.36-9+deb12u3",
				Source: "deb", SourcePackage: "glibc", SourceVersion: "2.36-9+deb12u3"},
		},
	}
	advisories = make(map[string]*cveAdvisory)
	matches = make(map[string]*cveMatch)
	order = nil
	ovalMatchSource(parsed, "debian:bookworm", "debian", []cveAgent{debianAgent},
		advisories, matches, &order)
	if len(order) != 1 {
		t.Fatalf("debian matches = %d, want 1", len(order))
	}
	match = matches[order[0]]
	if match.CVEID != "CVE-2024-0002" || match.FixedVersion != "0:2.36-9+deb12u4" ||
		match.SourcePackage != "glibc" || match.PackageName != "glibc" {
		t.Errorf("unexpected debian match: %+v", match)
	}

	// Patched versions must not match.
	ubuntuAgent.Apps[0].Version = "3.0.2-0ubuntu1.15"
	matches = make(map[string]*cveMatch)
	order = nil
	advisories = make(map[string]*cveAdvisory)
	ovalMatchSource(parsed, "ubuntu:24.04", "ubuntu", []cveAgent{ubuntuAgent},
		advisories, matches, &order)
	if len(order) != 0 {
		t.Errorf("patched package matched: %+v", order)
	}
}

func TestRedHatOSVMatching(t *testing.T) {
	record := `{
  "id": "RHSA-2024:0001",
  "upstream": ["CVE-2024-1000"],
  "summary": "Red Hat Security Advisory: openssl security update",
  "severity": [{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
  "published": "2026-01-01T00:00:00Z",
  "modified": "2026-01-02T00:00:00Z",
  "references": [{"type":"ADVISORY","url":"https://access.redhat.com/errata/RHSA-2024:0001"}],
  "affected": [{
    "package": {"name":"openssl","ecosystem":"Red Hat:enterprise_linux:9::baseos"},
    "ranges": [{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:3.0.7-28.el9_4"}]}]
  }]
}`
	var buffer bytes.Buffer
	zipWriter := zip.NewWriter(&buffer)
	entry, err := zipWriter.Create("RHSA-2024:0001.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte(record)); err != nil {
		t.Fatal(err)
	}
	if err := zipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	agent := cveAgent{
		ID: "33333333-3333-4333-8333-333333333333", OSName: "Red Hat Enterprise Linux", OSVersion: "9.4",
		Apps: []cveApp{
			{Key: "rpm:openssl:x86_64", Name: "openssl", Version: "1:3.0.7-27.el9_4", Source: "rpm"},
			{Key: "rpm:zlib:x86_64", Name: "zlib", Version: "1.2.11", Source: "rpm"},
		},
	}
	advisories := make(map[string]*cveAdvisory)
	matches := make(map[string]*cveMatch)
	var order []string
	if err := osvMatchAgents(buffer.Bytes(), "redhat:9", "9", []cveAgent{agent},
		advisories, matches, &order); err != nil {
		t.Fatal(err)
	}
	if len(order) != 1 {
		t.Fatalf("matches = %d, want 1", len(order))
	}
	match := matches[order[0]]
	if match.CVEID != "CVE-2024-1000" || match.FixedVersion != "1:3.0.7-28.el9_4" ||
		match.PackageName != "openssl" || match.Confidence != "high" {
		t.Errorf("unexpected match: %+v", match)
	}
	adv := advisories["CVE-2024-1000"]
	if adv == nil || adv.CVSSScore != 9.8 || adv.Severity != "critical" {
		t.Errorf("unexpected advisory: %+v", adv)
	}

	agent.Apps[0].Version = "1:3.0.7-28.el9_4"
	matches = make(map[string]*cveMatch)
	order = nil
	if err := osvMatchAgents(buffer.Bytes(), "redhat:9", "9", []cveAgent{agent},
		advisories, matches, &order); err != nil {
		t.Fatal(err)
	}
	if len(order) != 0 {
		t.Errorf("patched RPM matched: %v", order)
	}
}

func TestLiveOVALParse(t *testing.T) {
	path := os.Getenv("CMDB_TEST_OVAL_FILE")
	if path == "" {
		t.Skip("set CMDB_TEST_OVAL_FILE to a .bz2 OVAL feed to run")
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	parsed, err := parseOVAL(bzip2.NewReader(file))
	if err != nil {
		t.Fatalf("parseOVAL: %v", err)
	}
	if len(parsed.definitions) < 1000 {
		t.Fatalf("parsed only %d definitions", len(parsed.definitions))
	}
	t.Logf("definitions=%d tests=%d objects=%d states=%d variables=%d",
		len(parsed.definitions), len(parsed.tests), len(parsed.objects),
		len(parsed.states), len(parsed.variables))
	kind := os.Getenv("CMDB_TEST_OVAL_KIND")
	if kind == "" {
		return
	}
	appNames := []string{"openssl", "libssl3", "bash", "libc6", "vim", "curl", "openssh-client", "glibc"}
	apps := make([]cveApp, 0, len(appNames))
	for _, name := range appNames {
		apps = append(apps, cveApp{
			Key: "deb:" + name + ":amd64", Name: name, Version: "0",
			Source: "deb", SourcePackage: name, SourceVersion: "0",
		})
	}
	agent := cveAgent{ID: "11111111-1111-4111-8111-111111111111", OSName: "Ubuntu 24.04", OSVersion: "24.04", Apps: apps}
	advisories := make(map[string]*cveAdvisory)
	matches := make(map[string]*cveMatch)
	var order []string
	ovalMatchSource(parsed, "test:feed", kind, []cveAgent{agent}, advisories, matches, &order)
	t.Logf("matched advisories=%d matches=%d", len(advisories), len(order))
	if len(order) == 0 {
		t.Fatal("expected at least one match for ancient package versions")
	}
}

func TestLiveRedHatOSV(t *testing.T) {
	path := os.Getenv("CMDB_TEST_OSV_FILE")
	if path == "" {
		t.Skip("set CMDB_TEST_OSV_FILE to a Red Hat OSV all.zip to run")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"openssl", "bash", "curl", "vim", "openssh-clients", "kernel"}
	apps := make([]cveApp, 0, len(names))
	for _, name := range names {
		apps = append(apps, cveApp{
			Key: "rpm:" + name + ":x86_64", Name: name, Version: "0", Source: "rpm",
		})
	}
	agent := cveAgent{ID: "11111111-1111-4111-8111-111111111111", OSName: "Red Hat Enterprise Linux", OSVersion: "9.4", Apps: apps}
	advisories := make(map[string]*cveAdvisory)
	matches := make(map[string]*cveMatch)
	var order []string
	if err := osvMatchAgents(data, "redhat:9", "9", []cveAgent{agent}, advisories, matches, &order); err != nil {
		t.Fatal(err)
	}
	t.Logf("matched advisories=%d matches=%d", len(advisories), len(order))
	if len(order) == 0 {
		t.Fatal("expected at least one Red Hat OSV match")
	}
}

func TestLiveCVEFeeds(t *testing.T) {
	if os.Getenv("CMDB_TEST_LIVE_CVE") == "" {
		t.Skip("set CMDB_TEST_LIVE_CVE=1 to fetch live CISA KEV and EPSS feeds")
	}
	sync := newCVESync(nil, time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if kev, _, err := sync.fetchKEV(ctx); err != nil || len(kev) == 0 {
		t.Fatalf("KEV fetch: %v (entries=%d)", err, len(kev))
	} else {
		t.Logf("KEV entries=%d", len(kev))
	}
	if epss, _, err := sync.fetchEPSS(ctx); err != nil || len(epss) == 0 {
		t.Fatalf("EPSS fetch: %v (entries=%d)", err, len(epss))
	} else {
		t.Logf("EPSS entries=%d", len(epss))
	}
}

func TestDetectCVETarget(t *testing.T) {
	cases := []struct {
		agent    cveAgent
		sourceID string
		kind     string
	}{
		{cveAgent{OSName: "Ubuntu 24.04.1 LTS", OSVersion: "24.04", Apps: []cveApp{{Source: "deb"}}}, "ubuntu:24.04", "ubuntu"},
		{cveAgent{OSName: "Debian GNU/Linux 12 (bookworm)", OSVersion: "12", Apps: []cveApp{{Source: "deb"}}}, "debian:bookworm", "debian"},
		{cveAgent{OSName: "Red Hat Enterprise Linux", OSVersion: "9.4", Apps: []cveApp{{Source: "rpm"}}}, "redhat:9", "redhat"},
	}
	for _, test := range cases {
		got := detectCVETarget(test.agent)
		if got == nil || got.SourceID != test.sourceID || got.Kind != test.kind {
			t.Errorf("detectCVETarget(%+v) = %+v, want %s/%s", test.agent, got, test.sourceID, test.kind)
		}
	}
	if got := detectCVETarget(cveAgent{OSName: "Fedora Linux 43", OSVersion: "43", Apps: []cveApp{{Source: "rpm"}}}); got == nil || got.SourceID != "fedora:43" || got.Kind != "fedora" {
		t.Errorf("Fedora target = %+v, want fedora:43", got)
	}
	if got := detectCVETarget(cveAgent{OSName: "Kali GNU/Linux Rolling", OSVersion: "2026.3", Apps: []cveApp{{Source: "deb"}}}); got == nil || got.SourceID != "kali:rolling" || got.Kind != "kali" {
		t.Errorf("Kali target = %+v, want kali:rolling", got)
	}
	if got := detectCVETarget(cveAgent{OSName: "Windows Server 2022", OSVersion: "2022", Apps: []cveApp{{Source: "windows"}}}); got == nil || got.Kind != "windows" || got.SourceID != "nvd-cpe" {
		t.Errorf("Windows target = %+v, want windows/nvd-cpe", got)
	}
}
