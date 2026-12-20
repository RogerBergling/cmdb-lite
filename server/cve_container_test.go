package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func dockerPackageTestApp(key, name, version, source, installLocation string) cveApp {
	return cveApp{
		Key: key, Name: name, Version: version, Source: source,
		SourcePackage: name, SourceVersion: version,
		InstallLocation: installLocation,
	}
}

func dockerPackageLocation(t *testing.T, meta dockerPackageMeta) string {
	t.Helper()
	raw, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	return dockerPackageInstallPrefix + string(raw)
}

func TestContainerTargetsAndPackageNormalization(t *testing.T) {
	agentID := "11111111-1111-4111-8111-111111111111"
	ubuntuMeta := dockerPackageMeta{
		Container: "web", Image: "ubuntu:24.04", OSID: "ubuntu",
		OSName: "Ubuntu 24.04.1 LTS", OSVersion: "24.04", Codename: "noble",
		Architecture: "x86_64",
	}
	alpineMeta := dockerPackageMeta{
		Container: "proxy", Image: "alpine:3.19", OSID: "alpine",
		OSName: "Alpine Linux v3.19", OSVersion: "3.19.1",
		Architecture: "x86_64",
	}
	fedoraMeta := dockerPackageMeta{
		Container: "builder", Image: "fedora:41", OSID: "fedora",
		OSName: "Fedora Linux 41 (Container Image)", OSVersion: "41",
		Architecture: "x86_64",
	}
	agent := cveAgent{
		ID: agentID, DisplayName: "host", Hostname: "host",
		OSFamily: "linux", OSName: "Ubuntu 22.04.5 LTS", OSVersion: "22.04",
		Architecture: "x86_64",
		Apps: []cveApp{
			{Key: "deb:bash:amd64", Name: "bash", Version: "5.1-6", Source: "deb"},
			dockerPackageTestApp("docker:web:deb:openssl:amd64", "openssl",
				"3.0.13-0ubuntu3", "docker-deb", dockerPackageLocation(t, ubuntuMeta)),
			dockerPackageTestApp("docker:proxy:apk:musl:x86_64", "musl",
				"1.2.4-r1", "docker-apk", dockerPackageLocation(t, alpineMeta)),
			dockerPackageTestApp("docker:builder:rpm:openssl:x86_64", "openssl",
				"3.2.2-3.fc41", "docker-rpm", dockerPackageLocation(t, fedoraMeta)),
		},
	}
	targets := buildCVETargets([]cveAgent{agent})
	if targets["ubuntu:22.04"] == nil || len(targets["ubuntu:22.04"].Agents) != 1 {
		t.Fatalf("host Ubuntu target = %+v", targets["ubuntu:22.04"])
	}
	if targets["ubuntu:24.04"] == nil || len(targets["ubuntu:24.04"].Agents) != 1 ||
		targets["ubuntu:24.04"].Agents[0].ID != agentID {
		t.Fatalf("container Ubuntu target = %+v", targets["ubuntu:24.04"])
	}
	ubuntuAgent := targets["ubuntu:24.04"].Agents[0]
	if len(ubuntuAgent.Apps) != 1 || ubuntuAgent.Apps[0].Source != "deb" ||
		ubuntuAgent.Apps[0].Key != "docker:web:deb:openssl:amd64" {
		t.Fatalf("unexpected normalized Ubuntu container apps: %+v", ubuntuAgent.Apps)
	}
	if targets["alpine:3.19"] == nil || len(targets["alpine:3.19"].Agents) != 1 ||
		targets["alpine:3.19"].Kind != "alpine" ||
		targets["alpine:3.19"].Agents[0].Apps[0].Source != "apk" {
		t.Fatalf("Alpine target = %+v", targets["alpine:3.19"])
	}
	if targets["fedora:41"] == nil || len(targets["fedora:41"].Agents) != 1 ||
		targets["fedora:41"].Agents[0].Apps[0].Source != "rpm" {
		t.Fatalf("Fedora target = %+v", targets["fedora:41"])
	}
	if got := detectCVETarget(cveAgent{
		OSName: "Alpine Linux v3.19", OSVersion: "3.19.1", Apps: []cveApp{{Source: "apk"}},
	}); got == nil || got.SourceID != "alpine:3.19" || got.Kind != "alpine" ||
		got.Major != "Alpine:v3.19" || !strings.Contains(got.URL, "Alpine/all.zip") {
		t.Fatalf("Alpine detect = %+v", got)
	}
}

func TestAlpineOSVMatching(t *testing.T) {
	archive := buildTestZip(t, map[string]string{
		"ALPINE-CVE-2024-1.json": `{
  "id": "ALPINE-CVE-2024-1",
  "upstream": ["CVE-2024-7777"],
  "summary": "musl security issue",
  "affected": [{
    "package": {"name": "musl", "ecosystem": "Alpine:v3.19"},
    "ranges": [{"type": "ECOSYSTEM", "events": [
      {"introduced": "0"}, {"fixed": "1.2.4-r2"}]}]
  }]
}`,
		"ALPINE-other.json": `{
  "id": "ALPINE-CVE-2024-2", "upstream": ["CVE-2024-8888"],
  "summary": "other branch",
  "affected": [{
    "package": {"name": "musl", "ecosystem": "Alpine:v3.20"},
    "ranges": [{"type": "ECOSYSTEM", "events": [
      {"introduced": "0"}, {"fixed": "1.2.5-r1"}]}]
  }]
}`,
	})
	agent := cveAgent{
		ID:     "11111111-1111-4111-8111-111111111111",
		OSName: "Alpine Linux v3.19", OSVersion: "3.19.1",
		Apps: []cveApp{{
			Key: "docker:proxy:apk:musl:x86_64", Name: "musl",
			Version: "1.2.4-r1", Source: "apk",
		}},
	}
	matcher, label, useBinaries := osvTargetSettings("alpine", "Alpine:v3.19")
	advisories := make(map[string]*cveAdvisory)
	matches := make(map[string]*cveMatch)
	var order []string
	if err := osvMatchArchive(archive, "alpine:3.19", []cveAgent{agent},
		advisories, matches, &order, matcher, label, useBinaries); err != nil {
		t.Fatal(err)
	}
	if len(order) != 1 {
		t.Fatalf("matches = %+v", matches)
	}
	match := matches[order[0]]
	if match.CVEID != "CVE-2024-7777" || match.PackageSource != "apk" ||
		match.FixedVersion != "1.2.4-r2" || match.AppKey != "docker:proxy:apk:musl:x86_64" {
		t.Fatalf("unexpected Alpine match: %+v", match)
	}
	if advisories["CVE-2024-7777"] == nil {
		t.Fatal("missing Alpine advisory")
	}
	agent.Apps[0].Version = "1.2.4-r2"
	advisories = make(map[string]*cveAdvisory)
	matches = make(map[string]*cveMatch)
	order = nil
	if err := osvMatchArchive(archive, "alpine:3.19", []cveAgent{agent},
		advisories, matches, &order, matcher, label, useBinaries); err != nil {
		t.Fatal(err)
	}
	if len(order) != 0 {
		t.Fatalf("patched Alpine package matched: %+v", matches)
	}
}

func TestCompareAPKVersion(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.4-r1", "1.2.4-r2", -1},
		{"1.2.4-r2", "1.2.4-r1", 1},
		{"1.2.4-r0", "1.2.4-r0", 0},
		{"1.2.4-r10", "1.2.4-r2", 1},
		{"1.2.4_alpha1-r0", "1.2.4-r0", -1},
		{"1.2.4_rc1-r0", "1.2.4-r0", -1},
		{"1.2.4-r0", "1.2.4_p1-r0", -1},
	}
	for _, test := range cases {
		if got := compareAPKVersion(test.a, test.b); got != test.want {
			t.Errorf("compareAPKVersion(%q,%q) = %d, want %d",
				test.a, test.b, got, test.want)
		}
	}
}
