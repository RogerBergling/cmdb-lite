//go:build linux

package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFakeDockerTar(t *testing.T, dir, containerID, containerPath, content string) {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	if err := writer.WriteHeader(&tar.Header{
		Name: filepath.Base(containerPath), Mode: 0600, Size: int64(len(content)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	pathPart := strings.NewReplacer("/", "_", "\\", "_").Replace(containerPath)
	name := containerID + "_" + pathPart + ".tar"
	if err := os.WriteFile(filepath.Join(dir, name), buffer.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestReadDockerAppsScansContainerPackages(t *testing.T) {
	fakeDir := t.TempDir()
	records := []map[string]string{
		{
			"ID": "ubid1234567890", "Names": "/web", "Image": "ubuntu:24.04",
			"State":  "running",
			"Labels": "org.opencontainers.image.vendor=Ubuntu",
		},
		{
			"ID": "alpineid123456", "Names": "/proxy", "Image": "alpine:3.19",
			"State": "running",
		},
		{
			"ID": "rpmid12345678", "Names": "/builder", "Image": "fedora:41",
			"State": "running",
		},
		{
			"ID": "stoppedid12345", "Names": "/api", "Image": "debian:12",
			"State": "exited",
		},
	}
	var psOutput strings.Builder
	for _, record := range records {
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		psOutput.Write(raw)
		psOutput.WriteByte('\n')
	}
	if err := os.WriteFile(filepath.Join(fakeDir, "ps.json"), []byte(psOutput.String()), 0600); err != nil {
		t.Fatal(err)
	}
	writeFakeDockerTar(t, fakeDir, "ubid1234567890", "/etc/os-release",
		"PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n")
	writeFakeDockerTar(t, fakeDir, "ubid1234567890", "/var/lib/dpkg/status",
		"Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.13-0ubuntu3\n\n")
	writeFakeDockerTar(t, fakeDir, "alpineid123456", "/etc/os-release",
		"PRETTY_NAME=\"Alpine Linux v3.19\"\nID=alpine\nVERSION_ID=3.19.1\n")
	writeFakeDockerTar(t, fakeDir, "alpineid123456", "/lib/apk/db/installed",
		"C:Q1\nP:musl\nV:1.2.4-r1\nA:x86_64\no:musl\n\n")
	writeFakeDockerTar(t, fakeDir, "rpmid12345678", "/etc/os-release",
		"PRETTY_NAME=\"Fedora Linux 41 (Container Image)\"\nID=fedora\nVERSION_ID=41\n")
	if err := os.WriteFile(filepath.Join(fakeDir, "rpm.txt"),
		[]byte("openssl\t0\t3.2.2\t3.fc41\tx86_64\tFedora Project\t1700000000\t1234567\n"), 0600); err != nil {
		t.Fatal(err)
	}
	writeFakeDockerTar(t, fakeDir, "stoppedid12345", "/etc/os-release",
		"PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n")
	writeFakeDockerTar(t, fakeDir, "stoppedid12345", "/var/lib/dpkg/status",
		"Package: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.2.15-2+b7\n\n")
	script := `#!/bin/sh
set -eu
case "${1:-}" in
  ps)
    cat "$FAKE_DIR/ps.json"
    ;;
  cp)
    spec="$2"
    cid="${spec%%:*}"
    path="${spec#*:}"
    name="${cid}_$(printf '%s' "$path" | tr '/' '_').tar"
    if [ -f "$FAKE_DIR/$name" ]; then
      cat "$FAKE_DIR/$name"
    else
      exit 1
    fi
    ;;
  exec)
    cat "$FAKE_DIR/rpm.txt"
    ;;
  *)
    exit 1
    ;;
esac
`
	dockerPath := filepath.Join(fakeDir, "docker")
	if err := os.WriteFile(dockerPath, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_DIR", fakeDir)
	t.Setenv("PATH", fakeDir+":"+os.Getenv("PATH"))
	apps, errs := collectDockerApplications()
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %#v", errs)
	}
	byKey := make(map[string]Application)
	for _, app := range apps {
		byKey[app.Key] = app
	}
	for _, key := range []string{"docker:web", "docker:proxy", "docker:builder", "docker:api"} {
		if _, ok := byKey[key]; !ok {
			t.Fatalf("missing container metadata %q in %#v", key, apps)
		}
	}
	ubuntu := byKey["docker:web:deb:openssl:amd64"]
	if ubuntu.Source != "docker-deb" || ubuntu.Version != "3.0.13-0ubuntu3" ||
		!strings.HasPrefix(ubuntu.InstallLocation, "docker-pkg:") {
		t.Fatalf("unexpected Ubuntu container package: %#v", ubuntu)
	}
	var ubuntuMeta dockerPackageMeta
	if err := json.Unmarshal([]byte(strings.TrimPrefix(ubuntu.InstallLocation, "docker-pkg:")), &ubuntuMeta); err != nil {
		t.Fatal(err)
	}
	if ubuntuMeta.Container != "web" || ubuntuMeta.OSID != "ubuntu" ||
		ubuntuMeta.OSVersion != "24.04" || ubuntuMeta.Image != "ubuntu:24.04" {
		t.Fatalf("unexpected Ubuntu metadata: %#v", ubuntuMeta)
	}
	alpine := byKey["docker:proxy:apk:musl:x86_64"]
	if alpine.Source != "docker-apk" || alpine.Version != "1.2.4-r1" {
		t.Fatalf("unexpected Alpine container package: %#v", alpine)
	}
	fedora := byKey["docker:builder:rpm:openssl:x86_64"]
	if fedora.Source != "docker-rpm" || fedora.Version != "3.2.2-3.fc41" {
		t.Fatalf("unexpected Fedora container package: %#v", fedora)
	}
	stopped := byKey["docker:api:deb:bash:amd64"]
	if stopped.Source != "docker-deb" || stopped.Version != "5.2.15-2+b7" {
		t.Fatalf("unexpected stopped Debian container package: %#v", stopped)
	}
}
