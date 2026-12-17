package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestWindowsProductMappings(t *testing.T) {
	agent := cveAgent{
		ID:            "11111111-1111-4111-8111-111111111111",
		OSFamily:      "windows",
		OSName:        "Windows Server 2022 Standard",
		OSVersion:     "21H2 (build 20348.1234)",
		Architecture:  "x86_64",
		KernelVersion: "10.0.20348",
		Apps: []cveApp{
			{Key: "win:x86_64:chrome", Name: "Google Chrome", Version: "131.0.6778.85",
				Publisher: "Google LLC", Source: "windows", Architecture: "x86_64"},
			{Key: "win:x86_64:7zip", Name: "7-Zip 24.08 (x64)", Version: "24.08",
				Publisher: "Igor Pavlov", Source: "windows", Architecture: "x86_64"},
			{Key: "win:x86_64:python", Name: "Python 3.12.7 (64-bit)", Version: "3.12.7150.0",
				Publisher: "Python Software Foundation", Source: "windows", Architecture: "x86_64"},
			{Key: "win:x86_64:unknown", Name: "Acme Internal Tool", Version: "1.0",
				Publisher: "Acme", Source: "windows", Architecture: "x86_64"},
		},
	}
	mappings := buildWindowsMappings([]cveAgent{agent})
	byKey := make(map[string]cveWindowsMapping)
	for _, mapping := range mappings {
		byKey[mapping.AppKey+"\x00"+mapping.Vendor+"\x00"+mapping.Product] = mapping
	}
	osMapping, ok := byKey["winos:windows_server_2022\x00microsoft\x00windows_server_2022"]
	if !ok {
		t.Fatalf("missing Windows OS mapping: %+v", mappings)
	}
	if osMapping.Version != "10.0.20348.1234" || osMapping.TargetHW != "x64" ||
		osMapping.SourcePackage != "microsoft/windows_server_2022" || !osMapping.IsOS {
		t.Errorf("unexpected OS mapping: %+v", osMapping)
	}
	chrome, ok := byKey["win:x86_64:chrome\x00google\x00chrome"]
	if !ok || chrome.Version != "131.0.6778.85" ||
		chrome.PackageVersion != "131.0.6778.85" || chrome.TargetHW != "x64" {
		t.Errorf("unexpected Chrome mapping: %+v (found=%v)", chrome, ok)
	}
	if _, ok := byKey["win:x86_64:7zip\x007-zip\x007-zip"]; !ok {
		t.Error("missing 7-zip vendor alias mapping")
	}
	if _, ok := byKey["win:x86_64:7zip\x00igor_pavlov\x007-zip"]; !ok {
		t.Error("missing legacy 7-zip mapping")
	}
	python, ok := byKey["win:x86_64:python\x00python\x00python"]
	if !ok || python.Version != "3.12.7" {
		t.Errorf("unexpected Python mapping: %+v (found=%v)", python, ok)
	}
	for _, mapping := range mappings {
		if mapping.AppKey == "win:x86_64:unknown" {
			t.Errorf("unknown app should not be mapped: %+v", mapping)
		}
	}
}

func TestWindowsOSVersionAndProducts(t *testing.T) {
	cases := []struct {
		osName  string
		osVer   string
		kernel  string
		product string
		version string
		wantOK  bool
	}{
		{"Windows Server 2022 Standard", "21H2 (build 20348.1234)", "10.0.20348", "windows_server_2022", "10.0.20348.1234", true},
		{"Windows Server 2022 Datacenter", "25398.1000", "10.0.25398", "windows_server_2022_23h2", "10.0.25398.1000", true},
		{"Windows Server 2025", "24H2 (build 26100.2894)", "10.0.26100", "windows_server_2025", "10.0.26100.2894", true},
		{"Windows Server 2019", "1809 (build 17763.6532)", "10.0.17763", "windows_server_2019", "10.0.17763.6532", true},
		{"Windows Server 2016", "1607 (build 14393.7602)", "10.0.14393", "windows_server_2016", "10.0.14393.7602", true},
		{"Windows 11 Pro", "23H2 (build 22631.4890)", "10.0.22631", "windows_11_23h2", "10.0.22631.4890", true},
		{"Windows 11 Enterprise", "24H2 (build 26100.3107)", "10.0.26100", "windows_11_24h2", "10.0.26100.3107", true},
		{"Windows 10 Pro", "22H2 (build 19045.5487)", "10.0.19045", "windows_10_22h2", "10.0.19045.5487", true},
		{"Windows 10 Enterprise LTSC 2019", "1809 (build 17763.6893)", "10.0.17763", "windows_10_1809", "10.0.17763.6893", true},
		{"Windows Server 2022", "", "", "", "", false},
	}
	for _, test := range cases {
		agent := cveAgent{ID: "11111111-1111-4111-8111-111111111111",
			OSFamily: "windows", OSName: test.osName, OSVersion: test.osVer,
			KernelVersion: test.kernel, Architecture: "x86_64"}
		mapping, ok := windowsOSMapping(agent)
		if ok != test.wantOK {
			t.Errorf("%s/%s ok=%v, want %v", test.osName, test.osVer, ok, test.wantOK)
			continue
		}
		if !ok {
			continue
		}
		if mapping.Product != test.product || mapping.Version != test.version {
			t.Errorf("%s/%s mapped %s %s, want %s %s", test.osName, test.osVer,
				mapping.Product, mapping.Version, test.product, test.version)
		}
	}
}

func TestWindowsNVDMatching(t *testing.T) {
	feed := map[string]any{
		"cve_items": []any{
			nvdTestItem("CVE-2026-1111", "Windows Server 2022 OS issue", []any{
				nvdTestCPE("cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:*:*", "",
					"10.0.20348.3148", "", "", ""),
			}),
			nvdTestItem("CVE-2026-2222", "Windows Server x64 issue", []any{
				nvdTestCPE("cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:x64:*", "",
					"10.0.20348.3148", "", "", ""),
			}),
			nvdTestItem("CVE-2026-2223", "Windows Server arm64-only issue", []any{
				nvdTestCPE("cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:arm64:*", "",
					"10.0.20348.3148", "", "", ""),
			}),
			nvdTestItem("CVE-2026-3333", "Chrome Windows issue", []any{
				nvdTestCPE("cpe:2.3:a:google:chrome:*:*:*:*:*:windows:*:*", "",
					"131.0.6778.86", "", "", ""),
			}),
			nvdTestItem("CVE-2026-4444", "Chrome Android issue", []any{
				nvdTestCPE("cpe:2.3:a:google:chrome:*:*:*:*:*:android:*:*", "",
					"999.0", "", "", ""),
			}),
			nvdTestItem("CVE-2026-5555", "7-Zip issue", []any{
				nvdTestCPE("cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:windows:*:*", "",
					"24.09", "", "", ""),
			}),
			nvdTestItem("CVE-2026-6666", "Python issue", []any{
				nvdTestCPE("cpe:2.3:a:python:python:*:*:*:*:*:windows:*:*", "",
					"3.12.8", "", "", ""),
			}),
			nvdTestItem("CVE-2026-7777", "Windows 10 only issue", []any{
				nvdTestCPE("cpe:2.3:o:microsoft:windows_10_22h2:*:*:*:*:*:*:*:*", "",
					"10.0.19045.5608", "", "", ""),
			}),
			nvdTestItem("CVE-2026-8888", "Acme widget issue", []any{
				nvdTestCPE("cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", "",
					"2.0", "", "", ""),
			}),
		},
	}
	raw, err := json.Marshal(feed)
	if err != nil {
		t.Fatal(err)
	}
	agent := cveAgent{
		ID:            "11111111-1111-4111-8111-111111111111",
		DisplayName:   "win-host",
		OSFamily:      "windows",
		OSName:        "Windows Server 2022 Standard",
		OSVersion:     "21H2 (build 20348.1234)",
		Architecture:  "x86_64",
		KernelVersion: "10.0.20348",
		Apps: []cveApp{
			{Key: "win:x86_64:chrome", Name: "Google Chrome", Version: "131.0.6778.85",
				Publisher: "Google LLC", Source: "windows", Architecture: "x86_64"},
			{Key: "win:x86_64:7zip", Name: "7-Zip 24.08 (x64)", Version: "24.08",
				Publisher: "Igor Pavlov", Source: "windows", Architecture: "x86_64"},
			{Key: "win:x86_64:python", Name: "Python 3.12.7 (64-bit)", Version: "3.12.7150.0",
				Publisher: "Python Software Foundation", Source: "windows", Architecture: "x86_64"},
		},
	}
	windowsMappings := buildWindowsMappings([]cveAgent{agent})
	if len(windowsMappings) < 5 {
		t.Fatalf("windows mappings = %d, want at least 5", len(windowsMappings))
	}
	ciMappings := []cveProductMapping{{
		CIID: "22222222-2222-4222-8222-222222222222", Vendor: "acme",
		Product: "widget", Version: "1.2.3", Key: "acme:widget:1.2.3",
	}}
	advisories := make(map[string]*cveAdvisory)
	productMatches := make(map[string]*cveProductMatch)
	agentMatches := make(map[string]*cveMatch)
	var productOrder, agentOrder, scope []string
	if err := parseNVDFeedExtended(compressXZForTest(t, raw), ciMappings,
		windowsMappings, false, "nvd-cpe", advisories, productMatches,
		&productOrder, agentMatches, &agentOrder, &scope); err != nil {
		t.Fatal(err)
	}
	if len(productOrder) != 1 || productMatches[productOrder[0]].CVEID != "CVE-2026-8888" ||
		productMatches[productOrder[0]].FixedVersion != "2.0" {
		t.Errorf("unexpected product matches: %+v", productMatches)
	}
	if len(agentOrder) != 5 {
		t.Fatalf("agent matches = %d, want 5: %+v", len(agentOrder), agentMatches)
	}
	byCVE := make(map[string]*cveMatch)
	for _, key := range agentOrder {
		match := agentMatches[key]
		byCVE[match.CVEID] = match
	}
	osMatch := byCVE["CVE-2026-1111"]
	if osMatch == nil || osMatch.PackageName != agent.OSName ||
		osMatch.PackageVersion != "10.0.20348.1234" ||
		osMatch.FixedVersion != "10.0.20348.3148" ||
		osMatch.PackageSource != "windows" || osMatch.SourceID != "nvd-cpe" ||
		osMatch.AppKey != "winos:windows_server_2022" ||
		osMatch.SourcePackage != "microsoft/windows_server_2022" ||
		!strings.Contains(osMatch.Evidence, "NVD CPE match") {
		t.Errorf("unexpected Windows OS match: %+v", osMatch)
	}
	if byCVE["CVE-2026-2222"] == nil {
		t.Error("x64 OS criteria did not match x64 host")
	}
	if byCVE["CVE-2026-2223"] != nil {
		t.Error("arm64 criteria matched x64 host")
	}
	if byCVE["CVE-2026-7777"] != nil {
		t.Error("Windows 10 criteria matched Server 2022")
	}
	chrome := byCVE["CVE-2026-3333"]
	if chrome == nil || chrome.FixedVersion != "131.0.6778.86" ||
		chrome.AppKey != "win:x86_64:chrome" || chrome.PackageName != "Google Chrome" ||
		chrome.PackageVersion != "131.0.6778.85" ||
		chrome.SourcePackage != "google/chrome" {
		t.Errorf("unexpected Chrome match: %+v", chrome)
	}
	if byCVE["CVE-2026-4444"] != nil {
		t.Error("Android Chrome criteria matched Windows app")
	}
	sevenZip := byCVE["CVE-2026-5555"]
	if sevenZip == nil || sevenZip.FixedVersion != "24.09" ||
		sevenZip.PackageVersion != "24.08" ||
		sevenZip.SourcePackage != "7-zip/7-zip" {
		t.Errorf("unexpected 7-Zip match: %+v", sevenZip)
	}
	python := byCVE["CVE-2026-6666"]
	if python == nil || python.FixedVersion != "3.12.8" ||
		python.PackageVersion != "3.12.7" {
		t.Errorf("unexpected Python match: %+v", python)
	}

	// Patched OS and applications must no longer match when all criteria are
	// evaluated, demonstrating that build and package versions are enforced.
	patched := agent
	patched.OSVersion = "21H2 (build 20348.3148)"
	patched.Apps = []cveApp{
		{Key: "win:x86_64:chrome", Name: "Google Chrome", Version: "131.0.6778.86",
			Publisher: "Google LLC", Source: "windows", Architecture: "x86_64"},
		{Key: "win:x86_64:7zip", Name: "7-Zip 24.09 (x64)", Version: "24.09",
			Publisher: "Igor Pavlov", Source: "windows", Architecture: "x86_64"},
		{Key: "win:x86_64:python", Name: "Python 3.12.8 (64-bit)", Version: "3.12.8150.0",
			Publisher: "Python Software Foundation", Source: "windows", Architecture: "x86_64"},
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
		t.Errorf("patched Windows host matched: %+v", agentMatches)
	}
}

func TestWindowsMappingFingerprintChanges(t *testing.T) {
	base := []cveWindowsMapping{{
		SubjectKey: "app\x00agent\x00app", AgentID: "agent", AppKey: "app",
		PackageName: "Google Chrome", PackageVersion: "131.0.1",
		SourcePackage: "google/chrome", Vendor: "google", Product: "chrome",
		Version: "131.0.1", TargetHW: "x64",
	}}
	other := append([]cveWindowsMapping{}, base...)
	other[0].Version = "131.0.2"
	other[0].PackageVersion = "131.0.2"
	if nvdMappingFingerprint(nil, base) == nvdMappingFingerprint(nil, other) {
		t.Fatal("changed Windows mapping did not change fingerprint")
	}
}

func nvdTestItem(id, description string, matches []any) map[string]any {
	return map[string]any{
		"id": id, "vulnStatus": "Analyzed",
		"descriptions": []any{map[string]any{"lang": "en", "value": description}},
		"configurations": []any{map[string]any{
			"nodes": []any{map[string]any{"cpeMatch": matches}},
		}},
	}
}

func nvdTestCPE(criteria string, values ...string) map[string]any {
	pick := func(index int) string {
		if index < len(values) {
			return values[index]
		}
		return ""
	}
	match := map[string]any{"vulnerable": true, "criteria": criteria}
	if value := pick(0); value != "" {
		match["versionStartIncluding"] = value
	}
	if value := pick(1); value != "" {
		match["versionEndExcluding"] = value
	}
	if value := pick(2); value != "" {
		match["versionStartExcluding"] = value
	}
	if value := pick(3); value != "" {
		match["versionEndIncluding"] = value
	}
	return match
}

func TestLiveWindowsNVD(t *testing.T) {
	path := os.Getenv("CMDB_TEST_NVD_FEED")
	if path == "" {
		t.Skip("set CMDB_TEST_NVD_FEED to an NVD CVE JSON xz feed to run")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	agent := cveAgent{
		ID: "11111111-1111-4111-8111-111111111111", OSFamily: "windows",
		OSName:    "Windows Server 2022 Standard",
		OSVersion: "21H2 (build 20348.1000)", KernelVersion: "10.0.20348",
		Architecture: "x86_64",
		Apps: []cveApp{
			{Key: "win:x86_64:chrome", Name: "Google Chrome", Version: "100.0.4896.60",
				Publisher: "Google LLC", Source: "windows", Architecture: "x86_64"},
			{Key: "win:x86_64:7zip", Name: "7-Zip 19.00 (x64)", Version: "19.00",
				Publisher: "Igor Pavlov", Source: "windows", Architecture: "x86_64"},
			{Key: "win:x86_64:python", Name: "Python 3.9.0 (64-bit)", Version: "3.9.0",
				Publisher: "Python Software Foundation", Source: "windows", Architecture: "x86_64"},
		},
	}
	advisories := make(map[string]*cveAdvisory)
	productMatches := make(map[string]*cveProductMatch)
	agentMatches := make(map[string]*cveMatch)
	var productOrder, agentOrder, scope []string
	if err := parseNVDFeedExtended(data, nil, buildWindowsMappings([]cveAgent{agent}),
		false, "nvd-cpe", advisories, productMatches, &productOrder,
		agentMatches, &agentOrder, &scope); err != nil {
		t.Fatal(err)
	}
	t.Logf("windows live matches=%d advisories=%d", len(agentOrder), len(advisories))
	if len(agentOrder) == 0 {
		t.Fatal("expected Windows OS/application NVD matches")
	}
	withFixed := 0
	sample := ""
	for _, key := range agentOrder {
		match := agentMatches[key]
		if match.FixedVersion != "" {
			withFixed++
		}
		if sample == "" || match.AppKey == "winos:windows_server_2022" {
			sample = match.CVEID + " " + match.PackageName + " " + match.PackageVersion + " fixed=" + match.FixedVersion
		}
	}
	t.Logf("windows live matches with fixed version=%d sample=%s", withFixed, sample)
	if withFixed == 0 {
		t.Error("expected at least one Windows match with an NVD fixed version")
	}
}
