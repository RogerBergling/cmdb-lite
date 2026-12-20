//go:build linux

package main

import (
	"runtime"
	"testing"
)

func TestReadDpkgStatus(t *testing.T) {
	path := t.TempDir() + "/status"
	content := `Package: bash
Status: install ok installed
Architecture: amd64
Version: 5.2.15-2
Maintainer: Ubuntu Developers <ubuntu-devel@lists.ubuntu.com>
Installed-Size: 1234
Description: GNU Bourne Again SHell
 multi-line description

Package: removed
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0

Package: curl
Status: install ok installed
Architecture: amd64
Version: 8.5.0-2
Maintainer: Debian Curl Maintainers
Installed-Size: 456
Description: command line tool

Package: held
Status: hold ok installed
Architecture: amd64
Version: 2.0
Description: held package
`
	if err := writeFixture(path, content); err != nil {
		t.Fatal(err)
	}
	apps, errs := readDpkgStatus(path)
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %#v", errs)
	}
	if len(apps) != 3 {
		t.Fatalf("got %d apps, want 3: %#v", len(apps), apps)
	}
	if apps[0].Key != "deb:bash:amd64" || apps[0].Version != "5.2.15-2" || apps[0].SizeKB != 1234 {
		t.Fatalf("unexpected bash record: %#v", apps[0])
	}
	if apps[1].Key != "deb:curl:amd64" {
		t.Fatalf("unexpected curl record: %#v", apps[1])
	}
	if apps[2].Key != "deb:held:amd64" {
		t.Fatalf("held installed package was not collected: %#v", apps[2])
	}
	if apps[0].Source != "deb" || apps[0].Publisher == "" {
		t.Fatalf("missing package metadata: %#v", apps[0])
	}
}

func TestMemTotalMB(t *testing.T) {
	path := t.TempDir() + "/meminfo"
	if err := writeFixture(path, "MemTotal:       16316372 kB\nMemFree:         1234567 kB\n"); err != nil {
		t.Fatal(err)
	}
	if got := memTotalMB(path); got != 15933 {
		t.Fatalf("memTotalMB = %d, want 15933", got)
	}
	if got := memTotalMB(path + ".missing"); got != 0 {
		t.Fatalf("missing meminfo = %d", got)
	}
}

func TestReadDpkgEmpty(t *testing.T) {
	path := t.TempDir() + "/status"
	if err := writeFixture(path, ""); err != nil {
		t.Fatal(err)
	}
	apps, errs := readDpkgStatus(path)
	if len(apps) != 0 || len(errs) == 0 {
		t.Fatalf("empty dpkg status = %#v, %#v", apps, errs)
	}
}

func TestParseRPMOutput(t *testing.T) {
	output := "bash\t0\t5.2.15\t2.fc40\tx86_64\tFedora Project\t1710000000\t1234567\n" +
		"bad-record\n" +
		"kernel\t0\t6.8.0\t100.fc40\tx86_64\tFedora Project\t1710000001\t4567890\n"
	apps, errs := parseRPMOutput(output)
	if len(errs) != 1 {
		t.Fatalf("errors = %#v", errs)
	}
	if len(apps) != 2 {
		t.Fatalf("got %d apps, want 2: %#v", len(apps), apps)
	}
	if apps[0].Key != "rpm:bash:x86_64" || apps[0].Version != "5.2.15-2.fc40" {
		t.Fatalf("unexpected bash record: %#v", apps[0])
	}
	if apps[0].InstallDate == "" || apps[0].SizeKB != 1205 {
		t.Fatalf("unexpected rpm metadata: %#v", apps[0])
	}
	if apps[1].Key != "rpm:kernel:x86_64" {
		t.Fatalf("unexpected kernel record: %#v", apps[1])
	}
}

func TestParseFlatpakListOutput(t *testing.T) {
	output := "org.mozilla.firefox\tFirefox\t134.0.2\tstable\tx86_64\tflathub\tsystem\n" +
		"org.gnome.Calculator\tCalculator\t\tstable\taarch64\tflathub\tuser\n" +
		"malformed-line\n"
	apps, errs := parseFlatpakListOutput(output)
	if len(errs) != 1 {
		t.Fatalf("errors = %#v", errs)
	}
	if len(apps) != 2 {
		t.Fatalf("apps = %#v", apps)
	}
	if apps[0].Key != "flatpak:org.mozilla.firefox:x86_64" ||
		apps[0].Source != "flatpak" || apps[0].Name != "Firefox" ||
		apps[0].Version != "134.0.2" ||
		apps[0].SourcePackage != "org.mozilla.firefox" {
		t.Fatalf("unexpected flatpak app: %#v", apps[0])
	}
	if apps[1].Key != "flatpak:org.gnome.Calculator:aarch64" ||
		apps[1].Name != "Calculator" || apps[1].Architecture != "aarch64" {
		t.Fatalf("unexpected flatpak app: %#v", apps[1])
	}
}

func TestParseSnapListOutput(t *testing.T) {
	output := "Name               Version           Rev    Tracking       Publisher   Notes\n" +
		"firefox            134.0.2-1         5432   latest/stable  mozilla✓    -\n" +
		"code               1.96.2            123    latest/stable  vscode✓     classic\n" +
		"bad\n"
	apps, errs := parseSnapListOutput(output)
	if len(errs) != 1 {
		t.Fatalf("errors = %#v", errs)
	}
	if len(apps) != 2 {
		t.Fatalf("apps = %#v", apps)
	}
	if apps[0].Key != "snap:firefox:"+normalizedArchitecture(runtime.GOARCH) ||
		apps[0].Source != "snap" || apps[0].Version != "134.0.2-1" ||
		apps[0].Publisher != "mozilla" || apps[0].SourcePackage != "firefox" {
		t.Fatalf("unexpected snap app: %#v", apps[0])
	}
	if apps[1].Name != "code" || apps[1].InstallLocation != "latest/stable" {
		t.Fatalf("unexpected snap app: %#v", apps[1])
	}
}
