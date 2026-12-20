package main

import (
	"strings"
	"testing"
)

func TestUbuntuVendorStatusMapping(t *testing.T) {
	doc := &ubuntuCVEDocument{
		ID: "CVE-2026-110264",
		Packages: []ubuntuPackage{
			{
				Name: "ruby3.3",
				Statuses: []ubuntuPackageStatus{
					{ReleaseCodename: "noble", Status: "needs-triage"},
					{ReleaseCodename: "jammy", Status: "DNE"},
				},
			},
			{
				Name: "openssl",
				Statuses: []ubuntuPackageStatus{
					{ReleaseCodename: "noble", Status: "released", Description: "3.0.2-0ubuntu1.16"},
					{ReleaseCodename: "focal", Status: "ignored"},
					{ReleaseCodename: "jammy", Status: "deferred"},
					{ReleaseCodename: "bionic", Status: "not-affected", Description: "code not present"},
				},
			},
		},
	}
	tests := []struct {
		name       string
		match      cveUbuntuAPIMatch
		wantStatus string
		wantNote   string
	}{
		{
			name: "needs triage on noble",
			match: cveUbuntuAPIMatch{
				SourceID: "ubuntu:24.04", PackageName: "ruby3.3", SourcePackage: "ruby3.3",
			},
			wantStatus: "under_investigation",
			wantNote:   "noble ruby3.3: needs-triage",
		},
		{
			name: "package missing in release is not affected",
			match: cveUbuntuAPIMatch{
				SourceID: "ubuntu:22.04", PackageName: "libruby3.3", SourcePackage: "ruby3.3",
			},
			wantStatus: "not_affected",
			wantNote:   "Package not present",
		},
		{
			name: "released fix",
			match: cveUbuntuAPIMatch{
				SourceID: "ubuntu:24.04", PackageName: "libssl3", SourcePackage: "openssl",
			},
			wantStatus: "fixed",
			wantNote:   "3.0.2-0ubuntu1.16",
		},
		{
			name: "ignored maps to will not fix",
			match: cveUbuntuAPIMatch{
				SourceID: "ubuntu:20.04", PackageName: "openssl", SourcePackage: "openssl",
			},
			wantStatus: "will_not_fix",
		},
		{
			name: "deferred maps to no fix yet",
			match: cveUbuntuAPIMatch{
				SourceID: "ubuntu:22.04", PackageName: "openssl",
			},
			wantStatus: "no_fix_yet",
		},
		{
			name: "not affected",
			match: cveUbuntuAPIMatch{
				SourceID: "ubuntu:18.04", PackageName: "openssl",
			},
			wantStatus: "not_affected",
		},
		{
			name: "unknown package",
			match: cveUbuntuAPIMatch{
				SourceID: "ubuntu:24.04", PackageName: "not-listed",
			},
			wantStatus: "unknown",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			status, note := ubuntuStatusForMatch(doc, test.match)
			if status != test.wantStatus {
				t.Fatalf("status = %q, want %q (note %q)", status, test.wantStatus, note)
			}
			if test.wantNote != "" && !strings.Contains(note, test.wantNote) {
				t.Fatalf("note = %q, want substring %q", note, test.wantNote)
			}
		})
	}
}

func TestLinuxDesktopAppMappings(t *testing.T) {
	agent := cveAgent{
		ID:           "11111111-1111-4111-8111-111111111111",
		OSFamily:     "linux",
		OSName:       "Ubuntu 24.04.1 LTS",
		Architecture: "amd64",
		Apps: []cveApp{
			{
				Key:           "flatpak:org.mozilla.firefox:x86_64",
				Name:          "Firefox",
				Version:       "134.0.2",
				Source:        "flatpak",
				SourcePackage: "org.mozilla.firefox",
				Architecture:  "x86_64",
			},
		},
	}
	mappings := buildWindowsMappings([]cveAgent{agent})
	if len(mappings) != 1 {
		t.Fatalf("mappings = %#v", mappings)
	}
	m := mappings[0]
	if m.PackageSource != "flatpak" || m.Vendor != "mozilla" ||
		m.Product != "firefox" || m.Version != "134.0.2" ||
		m.PackageName != "Firefox" || m.AppKey != agent.Apps[0].Key {
		t.Fatalf("unexpected mapping: %#v", m)
	}
}

func TestUbuntuStatusPriority(t *testing.T) {
	if ubuntuStatusPriority("fixed") <= ubuntuStatusPriority("unknown") {
		t.Fatal("fixed status should win over unknown")
	}
	if mapUbuntuVendorStatus("DNE") != "not_affected" ||
		mapUbuntuVendorStatus("released") != "fixed" ||
		mapUbuntuVendorStatus("something-new") != "unknown" {
		t.Fatal("unexpected Ubuntu status mapping")
	}
}
