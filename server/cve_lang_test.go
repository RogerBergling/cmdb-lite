package main

import (
	"testing"
)

func TestDetectLanguageTargetsAndSources(t *testing.T) {
	agentID := "22222222-2222-4222-8222-222222222222"
	cases := []struct {
		source    string
		wantID    string
		wantName  string
		wantURL   string
		wantMajor string
	}{
		{"pypi", "osv:pypi", "PyPI OSV", "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip", "PyPI"},
		{"npm", "osv:npm", "npm OSV", "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip", "npm"},
		{"rubygems", "osv:rubygems", "RubyGems OSV", "https://osv-vulnerabilities.storage.googleapis.com/RubyGems/all.zip", "RubyGems"},
		{"packagist", "osv:packagist", "Packagist OSV", "https://osv-vulnerabilities.storage.googleapis.com/Packagist/all.zip", "Packagist"},
		{"golang", "osv:golang", "Go OSV", "https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip", "Go"},
		{"cargo", "osv:cargo", "crates.io OSV", "https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip", "crates.io"},
		{"maven", "osv:maven", "Maven OSV", "https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip", "Maven"},
		{"nuget", "osv:nuget", "NuGet OSV", "https://osv-vulnerabilities.storage.googleapis.com/NuGet/all.zip", "NuGet"},
	}
	for _, test := range cases {
		agent := cveAgent{
			ID: agentID, OSFamily: "sbom", OSName: "CycloneDX SBOM",
			Apps: []cveApp{{Key: "sbom:pkg", Name: "pkg", Version: "1.0", Source: test.source}},
		}
		target := detectCVETarget(agent)
		if target == nil {
			t.Fatalf("%s target = nil", test.source)
		}
		if target.SourceID != test.wantID || target.Name != test.wantName ||
			target.URL != test.wantURL || target.Major != test.wantMajor ||
			target.Kind != "osvlang" {
			t.Fatalf("%s target = %+v", test.source, target)
		}
	}

	mixed := detectCVETarget(cveAgent{
		ID: agentID, OSName: "Ubuntu 24.04", OSVersion: "24.04",
		Apps: []cveApp{
			{Key: "a", Name: "requests", Version: "1.0", Source: "pypi"},
			{Key: "b", Name: "lodash", Version: "4.0.0", Source: "npm"},
		},
	})
	if mixed != nil {
		t.Fatalf("mixed language agent target = %+v", mixed)
	}
	withOS := detectCVETarget(cveAgent{
		ID: agentID, OSName: "Ubuntu 24.04", OSVersion: "24.04",
		Apps: []cveApp{
			{Key: "deb", Name: "bash", Version: "5.2", Source: "deb"},
			{Key: "npm", Name: "lodash", Version: "4.0.0", Source: "npm"},
		},
	})
	if withOS == nil || withOS.Kind != "ubuntu" {
		t.Fatalf("mixed OS+language target = %+v", withOS)
	}
}

func TestOSVNormalizationAndComparators(t *testing.T) {
	if got := normalizeOSVPackageName("pypi", "My_Package.Name"); got != "my-package-name" {
		t.Fatalf("PyPI normalized name = %q", got)
	}
	if got := normalizeOSVPackageName("npm", "@Scope/Pkg"); got != "@scope/pkg" {
		t.Fatalf("npm normalized name = %q", got)
	}
	if got := normalizeOSVPackageVersion("golang", "v1.2.3"); got != "1.2.3" {
		t.Fatalf("Go normalized version = %q", got)
	}
	if got := normalizeOSVPackageVersion("maven", "v1.2.3"); got != "v1.2.3" {
		t.Fatalf("Maven normalized version = %q", got)
	}

	semverCases := []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.4", -1},
		{"1.10.0", "1.9.9", 1},
		{"v1.2.3", "1.2.3", 0},
		{"1.2.3+build", "1.2.3", 0},
		{"1.0.0-alpha", "1.0.0", -1},
		{"1.0.0-alpha.2", "1.0.0-alpha.10", -1},
		{"1.0.0-beta", "1.0.0-alpha", 1},
		{"4.17.20", "4.17.21", -1},
	}
	for _, test := range semverCases {
		if got := compareSemverVersion(test.a, test.b); got != test.want {
			t.Errorf("compareSemverVersion(%q,%q) = %d, want %d", test.a, test.b, got, test.want)
		}
	}
	looseCases := []struct {
		source, a, b string
		want         int
	}{
		{"pypi", "2.19.0", "2.20.0", -1},
		{"pypi", "1.0rc1", "1.0", -1},
		{"pypi", "1.0.post1", "1.0", 1},
		{"pypi", "1.0.dev1", "1.0", -1},
		{"rubygems", "7.0.4", "7.0.12", -1},
		{"maven", "2.14.1", "2.17.1", -1},
	}
	for _, test := range looseCases {
		if got := compareOSVPackageVersion(test.source, test.a, test.b); got != test.want {
			t.Errorf("compareOSVPackageVersion(%s,%q,%q) = %d, want %d", test.source, test.a, test.b, got, test.want)
		}
	}
}

func TestOSVLanguageArchiveMatching(t *testing.T) {
	archive := buildTestZip(t, map[string]string{
		"PYSEC-2018-1.json": `{
  "id": "PYSEC-2018-1", "aliases": ["CVE-2018-18074"],
  "summary": "Requests credentials leak", "details": "Requests issue.",
  "published": "2018-10-01T00:00:00Z", "modified": "2024-01-01T00:00:00Z",
  "affected": [{"package": {"name": "Requests", "ecosystem": "PyPI"},
    "ranges": [{"type": "ECOSYSTEM", "events": [
      {"introduced": "0"}, {"fixed": "2.20.0"}]}]}]
}`,
		"GHSA-npm-1.json": `{
  "id": "GHSA-npm-1", "aliases": ["CVE-2023-4000"],
  "summary": "npm vulnerable package", "details": "npm issue.",
  "affected": [{"package": {"name": "@Scope/Pkg", "ecosystem": "npm"},
    "ranges": [{"type": "SEMVER", "events": [
      {"introduced": "0"}, {"fixed": "1.2.4"}]}]}]
}`,
		"GO-2022-1.json": `{
  "id": "GO-2022-1", "aliases": ["CVE-2022-3000"],
  "summary": "Go module issue", "details": "Go issue.",
  "affected": [{"package": {"name": "github.com/example/mod", "ecosystem": "Go"},
    "ranges": [{"type": "SEMVER", "events": [
      {"introduced": "0"}, {"fixed": "1.7.7"}]}]}]
}`,
		"GHSA-open-1.json": `{
  "id": "GHSA-open-1", "aliases": ["CVE-2024-4001"],
  "summary": "Ruby issue without fix", "details": "Ruby issue.",
  "affected": [{"package": {"name": "rack", "ecosystem": "RubyGems"},
    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]
}`,
		"GHSA-maven-1.json": `{
  "id": "GHSA-maven-1", "aliases": ["CVE-2021-44228"],
  "summary": "Log4j issue", "details": "Maven issue.",
  "affected": [{"package": {"name": "org.apache.logging.log4j:log4j-core", "ecosystem": "Maven"},
    "ranges": [{"type": "ECOSYSTEM", "events": [
      {"introduced": "0"}, {"fixed": "2.17.1"}]}]}]
}`,
		"GHSA-composer-1.json": `{
  "id": "GHSA-composer-1", "aliases": ["CVE-2023-4002"],
  "summary": "Packagist issue", "details": "Composer issue.",
  "affected": [{"package": {"name": "symfony/http-foundation", "ecosystem": "Packagist"},
    "ranges": [{"type": "ECOSYSTEM", "events": [
      {"introduced": "0"}, {"fixed": "5.4.20"}]}]}]
}`,
		"GHSA-cargo-1.json": `{
  "id": "GHSA-cargo-1", "aliases": ["CVE-2020-4003"],
  "summary": "crate issue", "details": "Cargo issue.",
  "affected": [{"package": {"name": "time", "ecosystem": "crates.io"},
    "ranges": [{"type": "SEMVER", "events": [
      {"introduced": "0"}, {"fixed": "0.2.23"}]}]}]
}`,
		"GHSA-nuget-1.json": `{
  "id": "GHSA-nuget-1", "aliases": ["CVE-2024-4004"],
  "summary": "NuGet issue", "details": "NuGet issue.",
  "affected": [{"package": {"name": "Newtonsoft.Json", "ecosystem": "NuGet"},
    "ranges": [{"type": "ECOSYSTEM", "events": [
      {"introduced": "0"}, {"fixed": "13.0.1"}]}]}]
}`,
	})

	agentID := "33333333-3333-4333-8333-333333333333"
	cases := []struct {
		source, ecosystem, name, version, cve, fixed, wantPkgSource string
	}{
		{"pypi", "PyPI", "requests", "2.19.0", "CVE-2018-18074", "2.20.0", "pypi"},
		{"npm", "npm", "@scope/pkg", "1.2.3", "CVE-2023-4000", "1.2.4", "npm"},
		{"golang", "Go", "github.com/example/mod", "v1.7.4", "CVE-2022-3000", "1.7.7", "golang"},
		{"maven", "Maven", "org.apache.logging.log4j:log4j-core", "2.14.1", "CVE-2021-44228", "2.17.1", "maven"},
		{"packagist", "Packagist", "symfony/http-foundation", "5.4.1", "CVE-2023-4002", "5.4.20", "packagist"},
		{"cargo", "crates.io", "time", "0.2.22", "CVE-2020-4003", "0.2.23", "cargo"},
		{"nuget", "NuGet", "Newtonsoft.Json", "12.0.1", "CVE-2024-4004", "13.0.1", "nuget"},
	}
	for _, test := range cases {
		agent := cveAgent{
			ID: agentID, OSFamily: "sbom", OSName: "CycloneDX SBOM",
			Apps: []cveApp{{Key: "sbom:" + test.name, Name: test.name,
				Version: test.version, Source: test.source}},
		}
		matcher, label, useBinaries := osvTargetSettings("osvlang", test.ecosystem)
		advisories := make(map[string]*cveAdvisory)
		matches := make(map[string]*cveMatch)
		var order []string
		if err := osvMatchArchive(archive, "osv:"+test.source, []cveAgent{agent},
			advisories, matches, &order, matcher, label, useBinaries); err != nil {
			t.Fatal(err)
		}
		if len(order) != 1 {
			t.Fatalf("%s matches = %+v, order=%v", test.source, matches, order)
		}
		match := matches[order[0]]
		if match.CVEID != test.cve || match.PackageSource != test.wantPkgSource ||
			match.FixedVersion != test.fixed || match.Confidence != "high" ||
			match.SourceID != "osv:"+test.source {
			t.Fatalf("%s match = %+v", test.source, match)
		}
		if advisories[test.cve] == nil || advisories[test.cve].SourceID != "osv:"+test.source {
			t.Fatalf("%s advisory = %+v", test.source, advisories[test.cve])
		}
	}

	// An installed version at or above the fixed version must not match.
	agent := cveAgent{
		ID: agentID, OSFamily: "sbom", OSName: "CycloneDX SBOM",
		Apps: []cveApp{{Key: "sbom:requests", Name: "requests",
			Version: "2.20.0", Source: "pypi"}},
	}
	matcher, label, useBinaries := osvTargetSettings("osvlang", "PyPI")
	advisories := make(map[string]*cveAdvisory)
	matches := make(map[string]*cveMatch)
	var order []string
	if err := osvMatchArchive(archive, "osv:pypi", []cveAgent{agent},
		advisories, matches, &order, matcher, label, useBinaries); err != nil {
		t.Fatal(err)
	}
	if len(order) != 0 {
		t.Fatalf("fixed PyPI version matched: %+v", matches)
	}

	// Open-ended range produces a medium-confidence match with no fixed version.
	agent = cveAgent{
		ID: agentID, OSFamily: "sbom", OSName: "CycloneDX SBOM",
		Apps: []cveApp{{Key: "sbom:rack", Name: "rack", Version: "2.2.0", Source: "rubygems"}},
	}
	matcher, label, useBinaries = osvTargetSettings("osvlang", "RubyGems")
	advisories = make(map[string]*cveAdvisory)
	matches = make(map[string]*cveMatch)
	order = nil
	if err := osvMatchArchive(archive, "osv:rubygems", []cveAgent{agent},
		advisories, matches, &order, matcher, label, useBinaries); err != nil {
		t.Fatal(err)
	}
	if len(order) != 1 || matches[order[0]].FixedVersion != "" ||
		matches[order[0]].Confidence != "medium" {
		t.Fatalf("open RubyGems match = %+v", matches)
	}

	// Another ecosystem's record must not match even with the same package name.
	agent = cveAgent{
		ID: agentID, OSFamily: "sbom", OSName: "CycloneDX SBOM",
		Apps: []cveApp{{Key: "sbom:requests", Name: "requests", Version: "2.19.0", Source: "npm"}},
	}
	matcher, label, useBinaries = osvTargetSettings("osvlang", "PyPI")
	advisories = make(map[string]*cveAdvisory)
	matches = make(map[string]*cveMatch)
	order = nil
	if err := osvMatchArchive(archive, "osv:pypi", []cveAgent{agent},
		advisories, matches, &order, matcher, label, useBinaries); err != nil {
		t.Fatal(err)
	}
	if len(order) != 0 {
		t.Fatalf("cross-ecosystem package matched: %+v", matches)
	}

	// GIT-only ranges are skipped rather than compared to package versions.
	gitArchive := buildTestZip(t, map[string]string{
		"PYSEC-git.json": `{
  "id": "PYSEC-git", "aliases": ["CVE-2024-4999"], "summary": "git range",
  "affected": [{"package": {"name": "gitpkg", "ecosystem": "PyPI"},
    "ranges": [{"type": "GIT", "events": [
      {"introduced": "0000000000000000000000000000000000000000"},
      {"fixed": "1111111111111111111111111111111111111111"}]}]}]
}`,
	})
	agent = cveAgent{
		ID: agentID, OSFamily: "sbom", OSName: "CycloneDX SBOM",
		Apps: []cveApp{{Key: "sbom:gitpkg", Name: "gitpkg", Version: "1.0.0", Source: "pypi"}},
	}
	matcher, label, useBinaries = osvTargetSettings("osvlang", "PyPI")
	advisories = make(map[string]*cveAdvisory)
	matches = make(map[string]*cveMatch)
	order = nil
	if err := osvMatchArchive(gitArchive, "osv:pypi", []cveAgent{agent},
		advisories, matches, &order, matcher, label, useBinaries); err != nil {
		t.Fatal(err)
	}
	if len(order) != 0 {
		t.Fatalf("GIT range matched package version: %+v", matches)
	}
}

func TestSBOMAndLanguageContainerTargets(t *testing.T) {
	agentID := "44444444-4444-4444-8444-444444444444"
	sbom := cveAgent{
		ID: agentID, DisplayName: "web-api", OSFamily: "sbom",
		OSName: "Ubuntu 24.04", OSVersion: "24.04",
		Apps: []cveApp{
			{Key: "sbom:deb:openssl", Name: "openssl", Version: "3.0.13-0ubuntu3", Source: "deb"},
			{Key: "sbom:pypi:requests", Name: "requests", Version: "2.19.0", Source: "pypi"},
			{Key: "sbom:npm:lodash", Name: "lodash", Version: "4.17.20", Source: "npm"},
			{Key: "sbom:generic", Name: "custom", Version: "1.0", Source: "sbom"},
		},
	}
	targets := buildCVETargets([]cveAgent{sbom})
	if targets["ubuntu:24.04"] == nil || len(targets["ubuntu:24.04"].Agents) != 1 ||
		len(targets["ubuntu:24.04"].Agents[0].Apps) != 1 ||
		targets["ubuntu:24.04"].Agents[0].Apps[0].Source != "deb" {
		t.Fatalf("SBOM OS target = %+v", targets["ubuntu:24.04"])
	}
	if targets["osv:pypi"] == nil || len(targets["osv:pypi"].Agents) != 1 ||
		targets["osv:pypi"].Agents[0].Apps[0].Name != "requests" {
		t.Fatalf("SBOM PyPI target = %+v", targets["osv:pypi"])
	}
	if targets["osv:npm"] == nil || len(targets["osv:npm"].Agents) != 1 ||
		targets["osv:npm"].Agents[0].Apps[0].Name != "lodash" {
		t.Fatalf("SBOM npm target = %+v", targets["osv:npm"])
	}
	if targets["osv:sbom"] != nil {
		t.Fatalf("generic SBOM component created target")
	}

	meta := dockerPackageMeta{
		Container: "api", Image: "python:3.12-slim", OSID: "", OSName: "python",
		OSVersion: "", Architecture: "x86_64",
	}
	containerAgent := cveAgent{
		ID: agentID, OSName: "python:3.12-slim",
		Apps: []cveApp{dockerPackageTestApp("docker:api:pypi:requests:2.19.0",
			"requests", "2.19.0", "docker-pypi", dockerPackageLocation(t, meta))},
	}
	targets = buildCVETargets([]cveAgent{containerAgent})
	if targets["osv:pypi"] == nil || len(targets["osv:pypi"].Agents) != 1 ||
		targets["osv:pypi"].Agents[0].Apps[0].Source != "pypi" ||
		targets["osv:pypi"].Agents[0].Apps[0].Key != "docker:api:pypi:requests:2.19.0" {
		t.Fatalf("container PyPI target = %+v", targets)
	}
}

func TestContainerExtraLanguageSources(t *testing.T) {
	agentID := "55555555-5555-4555-8555-555555555555"
	cases := []struct {
		dockerSource string
		source       string
		targetID     string
	}{
		{"docker-golang", "golang", "osv:golang"},
		{"docker-cargo", "cargo", "osv:cargo"},
		{"docker-maven", "maven", "osv:maven"},
		{"docker-nuget", "nuget", "osv:nuget"},
	}
	for _, test := range cases {
		meta := dockerPackageMeta{
			Container: "app", Image: "example:1", OSID: "", OSName: "example",
			OSVersion: "", Architecture: "x86_64",
		}
		agent := cveAgent{
			ID: agentID, OSName: "example:1",
			Apps: []cveApp{dockerPackageTestApp(
				"docker:app:"+test.source+":pkg:1.0", "pkg", "1.0",
				test.dockerSource, dockerPackageLocation(t, meta))},
		}
		targets := buildCVETargets([]cveAgent{agent})
		target := targets[test.targetID]
		if target == nil || len(target.Agents) != 1 ||
			len(target.Agents[0].Apps) != 1 ||
			target.Agents[0].Apps[0].Source != test.source {
			t.Fatalf("%s target = %+v", test.dockerSource, target)
		}
	}
}
