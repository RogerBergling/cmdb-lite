package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDockerImageMappings(t *testing.T) {
	agent := cveAgent{
		ID:           "11111111-1111-4111-8111-111111111111",
		OSFamily:     "linux",
		OSName:       "Ubuntu 24.04.1 LTS",
		Architecture: "amd64",
		Apps: []cveApp{
			{
				Key: "docker:web", Name: "nginx (web)", Version: "1.25.3",
				Publisher: "nginx", Source: "docker", SourcePackage: "nginx",
				SourceVersion: "1.25.3", Architecture: "x86_64",
			},
			{
				Key: "docker:cache", Name: "redis (cache)", Version: "latest",
				Publisher: "redis", Source: "docker", SourcePackage: "redis",
				SourceVersion: "latest", Architecture: "x86_64",
			},
			{
				Key: "docker:cloud", Name: "nextcloud (cloud)", Version: "30.0.2",
				Publisher: "nextcloud", Source: "docker", SourcePackage: "nextcloud",
				SourceVersion: "30.0.2", Architecture: "x86_64",
			},
			{
				Key: "docker:tool", Name: "ghcr.io/acme/tool (tool)", Version: "2.1.0",
				Publisher: "acme", Source: "docker", SourcePackage: "ghcr.io/acme/tool",
				SourceVersion: "v2.1.0", Architecture: "x86_64",
			},
		},
	}
	mappings := buildWindowsMappings([]cveAgent{agent})
	byKey := make(map[string]cveWindowsMapping)
	for _, mapping := range mappings {
		byKey[mapping.AppKey+"\x00"+mapping.Vendor+"\x00"+mapping.Product] = mapping
	}
	if len(mappings) != 3 {
		t.Fatalf("mappings = %d, want 3 (nginx x2 + nextcloud): %#v", len(mappings), mappings)
	}
	nginxF5, ok := byKey["docker:web\x00f5\x00nginx"]
	if !ok || nginxF5.PackageSource != "docker" || nginxF5.Version != "1.25.3" ||
		nginxF5.PackageVersion != "1.25.3" || nginxF5.SourcePackage != "nginx" ||
		nginxF5.TargetHW != "x64" || !strings.HasPrefix(nginxF5.SubjectKey, "docker\x00") {
		t.Errorf("unexpected nginx mapping: %+v (found=%v)", nginxF5, ok)
	}
	if _, ok := byKey["docker:web\x00nginx\x00nginx"]; !ok {
		t.Error("missing legacy nginx vendor mapping")
	}
	if nextcloud, ok := byKey["docker:cloud\x00nextcloud\x00nextcloud_server"]; !ok ||
		nextcloud.Version != "30.0.2" {
		t.Errorf("unexpected nextcloud mapping: %+v (found=%v)", nextcloud, ok)
	}
	for _, mapping := range mappings {
		if mapping.AppKey == "docker:cache" || mapping.AppKey == "docker:tool" {
			t.Errorf("unmatched Docker app should not be mapped: %+v", mapping)
		}
	}
}

func TestDockerNVDMatching(t *testing.T) {
	feed := map[string]any{
		"cve_items": []any{
			nvdTestItem("CVE-2026-9001", "F5 nginx issue", []any{
				nvdTestCPE("cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "",
					"1.25.4", "", "", ""),
			}),
			nvdTestItem("CVE-2026-9002", "nginx Linux issue", []any{
				nvdTestCPE("cpe:2.3:a:nginx:nginx:*:*:*:*:*:linux:*:*", "",
					"1.25.4", "", "", ""),
			}),
			nvdTestItem("CVE-2026-9003", "Nextcloud server issue", []any{
				nvdTestCPE("cpe:2.3:a:nextcloud:nextcloud_server:*:*:*:*:*:*:*:*", "",
					"30.0.3", "", "", ""),
			}),
			nvdTestItem("CVE-2026-9004", "Redis issue", []any{
				nvdTestCPE("cpe:2.3:a:redis:redis:*:*:*:*:*:*:*:*", "",
					"7.2.4", "", "", ""),
			}),
			nvdTestItem("CVE-2026-9005", "Unknown image issue", []any{
				nvdTestCPE("cpe:2.3:a:acme:tool:*:*:*:*:*:*:*:*", "",
					"2.2.0", "", "", ""),
			}),
		},
	}
	raw, err := json.Marshal(feed)
	if err != nil {
		t.Fatal(err)
	}
	agent := cveAgent{
		ID:           "11111111-1111-4111-8111-111111111111",
		DisplayName:  "docker-host",
		OSFamily:     "linux",
		OSName:       "Ubuntu 24.04.1 LTS",
		Architecture: "amd64",
		Apps: []cveApp{
			{
				Key: "docker:web", Name: "nginx (web)", Version: "1.25.3",
				Publisher: "nginx", Source: "docker", SourcePackage: "nginx",
				SourceVersion: "1.25.3", Architecture: "x86_64",
			},
			{
				Key: "docker:cloud", Name: "nextcloud (cloud)", Version: "30.0.2",
				Publisher: "nextcloud", Source: "docker", SourcePackage: "nextcloud",
				SourceVersion: "30.0.2", Architecture: "x86_64",
			},
			{
				Key: "docker:cache", Name: "redis (cache)", Version: "latest",
				Publisher: "redis", Source: "docker", SourcePackage: "redis",
				SourceVersion: "latest", Architecture: "x86_64",
			},
			{
				Key: "docker:tool", Name: "ghcr.io/acme/tool (tool)", Version: "2.1.0",
				Publisher: "acme", Source: "docker", SourcePackage: "ghcr.io/acme/tool",
				SourceVersion: "v2.1.0", Architecture: "x86_64",
			},
		},
	}
	advisories := make(map[string]*cveAdvisory)
	productMatches := make(map[string]*cveProductMatch)
	agentMatches := make(map[string]*cveMatch)
	var productOrder, agentOrder, scope []string
	if err := parseNVDFeedExtended(compressXZForTest(t, raw), nil,
		buildWindowsMappings([]cveAgent{agent}), false, "nvd-cpe",
		advisories, productMatches, &productOrder, agentMatches,
		&agentOrder, &scope); err != nil {
		t.Fatal(err)
	}
	if len(agentOrder) != 3 {
		t.Fatalf("agent matches = %d, want 3: %+v", len(agentOrder), agentMatches)
	}
	byCVE := make(map[string]*cveMatch)
	for _, key := range agentOrder {
		match := agentMatches[key]
		byCVE[match.CVEID] = match
	}
	for _, cveID := range []string{"CVE-2026-9001", "CVE-2026-9002"} {
		match := byCVE[cveID]
		if match == nil || match.PackageSource != "docker" ||
			match.SourcePackage != "nginx" || match.PackageVersion != "1.25.3" ||
			match.FixedVersion != "1.25.4" || match.AppKey != "docker:web" ||
			!strings.Contains(match.Evidence, "Docker application") {
			t.Errorf("unexpected nginx match %s: %+v", cveID, match)
		}
	}
	nextcloud := byCVE["CVE-2026-9003"]
	if nextcloud == nil || nextcloud.PackageSource != "docker" ||
		nextcloud.SourcePackage != "nextcloud" ||
		nextcloud.PackageVersion != "30.0.2" ||
		nextcloud.FixedVersion != "30.0.3" {
		t.Errorf("unexpected nextcloud match: %+v", nextcloud)
	}
	if byCVE["CVE-2026-9004"] != nil || byCVE["CVE-2026-9005"] != nil {
		t.Errorf("latest/unknown image matched: %+v", byCVE)
	}

	patched := agent
	patched.Apps = []cveApp{
		{
			Key: "docker:web", Name: "nginx (web)", Version: "1.25.4",
			Publisher: "nginx", Source: "docker", SourcePackage: "nginx",
			SourceVersion: "1.25.4", Architecture: "x86_64",
		},
		{
			Key: "docker:cloud", Name: "nextcloud (cloud)", Version: "30.0.3",
			Publisher: "nextcloud", Source: "docker", SourcePackage: "nextcloud",
			SourceVersion: "30.0.3", Architecture: "x86_64",
		},
	}
	advisories = make(map[string]*cveAdvisory)
	productMatches = make(map[string]*cveProductMatch)
	agentMatches = make(map[string]*cveMatch)
	productOrder, agentOrder, scope = nil, nil, nil
	if err := parseNVDFeedExtended(compressXZForTest(t, raw), nil,
		buildWindowsMappings([]cveAgent{patched}), false, "nvd-cpe",
		advisories, productMatches, &productOrder, agentMatches,
		&agentOrder, &scope); err != nil {
		t.Fatal(err)
	}
	if len(agentOrder) != 0 {
		t.Errorf("patched Docker host matched: %+v", agentMatches)
	}
}
