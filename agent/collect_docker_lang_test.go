//go:build linux

package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func writeFakeDockerFilesTar(t *testing.T, dir, containerID, containerPath string,
	files map[string]string) {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for name, content := range files {
		if err := writer.WriteHeader(&tar.Header{
			Name: name, Mode: 0600, Size: int64(len(content)),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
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

func TestParseDockerLanguageJSON(t *testing.T) {
	raw := []byte("warning: ignored\n" + `[{"name":"requests","version":"2.19.0"},` +
		`{"name":"Requests","version":"2.19.0"},{"name":"","version":"1"},` +
		`{"name":"urllib3","version":""},{"name":"urllib3","version":"1.26.0"}]`)
	packages := parseDockerLanguageJSON(raw)
	if len(packages) != 2 || packages[0].Name != "requests" ||
		packages[0].Version != "2.19.0" || packages[1].Name != "urllib3" ||
		packages[1].Version != "1.26.0" {
		t.Fatalf("parsed language packages = %#v", packages)
	}
	big := make([]dockerLanguagePackage, 0, dockerMaxLanguagePackages+5)
	for i := 0; i < dockerMaxLanguagePackages+5; i++ {
		big = append(big, dockerLanguagePackage{Name: "pkg-" + strconv.Itoa(i), Version: "1.0"})
	}
	data, err := json.Marshal(big)
	if err != nil {
		t.Fatal(err)
	}
	if got := parseDockerLanguageJSON(append([]byte("noise"), data...)); len(got) != dockerMaxLanguagePackages {
		t.Fatalf("language package cap = %d", len(got))
	}
	apps := dockerLanguageApps("pypi", packages)
	if len(apps) != 2 || apps[0].Key != "pypi:requests:2.19.0" ||
		apps[0].Source != "pypi" || apps[0].SourcePackage != "requests" ||
		apps[0].SourceVersion != "2.19.0" {
		t.Fatalf("language apps = %#v", apps)
	}
}

func TestFallbackDockerOSAndArchiveFiles(t *testing.T) {
	cases := []struct {
		repo, tag, id, version string
	}{
		{"ubuntu", "24.04", "ubuntu", "24.04"},
		{"debian", "12", "debian", "12"},
		{"alpine", "3.19.1", "alpine", "3.19.1"},
		{"rockylinux", "9.4", "rocky", "9.4"},
		{"opensuse/leap", "15.6", "opensuse-leap", "15.6"},
	}
	for _, test := range cases {
		info := fallbackDockerOSInfo(dockerContainer{repo: test.repo, tag: test.tag})
		if info.ID != test.id || info.Version != test.version || info.Name == "" {
			t.Errorf("fallback(%s:%s) = %#v", test.repo, test.tag, info)
		}
	}
	if got := fallbackDockerOSInfo(dockerContainer{repo: "scratch"}); got.Name != "" || got.ID != "" {
		t.Fatalf("scratch fallback = %#v", got)
	}

	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	for _, content := range []string{
		"Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.13-0ubuntu3\n\n",
		"Package: curl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 8.5.0-2ubuntu10.1\n\n",
	} {
		if err := writer.WriteHeader(&tar.Header{Name: "status.d/file", Mode: 0600, Size: int64(len(content))}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	files, err := extractDockerArchiveFiles(&archive, 1<<20, 10)
	if err != nil || len(files) != 2 {
		t.Fatalf("archive files = %d, %v", len(files), err)
	}
	if _, err := extractDockerArchiveFiles(bytes.NewReader(archive.Bytes()), 16, 10); err == nil {
		t.Fatal("oversized archive files accepted")
	}
	if _, err := extractDockerArchiveFiles(bytes.NewReader(archive.Bytes()), 1<<20, 1); err == nil {
		t.Fatal("too many archive files accepted")
	}
}

func TestReadDockerAppsDeepScanCoverage(t *testing.T) {
	fakeDir := t.TempDir()
	records := []map[string]string{
		{"ID": "pyid123456789012", "Names": "/pyapp", "Image": "python:3.12-slim", "State": "running"},
		{"ID": "polyid1234567890", "Names": "/polyglot", "Image": "scratch:latest", "State": "running"},
		{"ID": "distrolessid1234", "Names": "/distroless", "Image": "gcr.io/distroless/base-debian12:latest", "State": "exited"},
		{"ID": "stoppedrpmid123", "Names": "/stopped-rpm", "Image": "fedora:41", "State": "exited"},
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
	writeFakeDockerTar(t, fakeDir, "pyid123456789012", "/etc/os-release",
		"PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n")
	writeFakeDockerFilesTar(t, fakeDir, "distrolessid1234", "/var/lib/dpkg/status.d", map[string]string{
		"openssl": "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.13-0ubuntu3\n\n",
		"curl":    "Package: curl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 8.5.0-2ubuntu10.1\n\n",
	})
	writeFakeDockerTar(t, fakeDir, "stoppedrpmid123", "/etc/os-release",
		"PRETTY_NAME=\"Fedora Linux 41 (Container Image)\"\nID=fedora\nVERSION_ID=41\n")
	writeFakeDockerTar(t, fakeDir, "stoppedrpmid123", "/var/lib/rpm/rpmdb.sqlite",
		"fake-rpmdb")
	if err := os.WriteFile(filepath.Join(fakeDir, "python.json"),
		[]byte(`[{"name":"requests","version":"2.19.0"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeDir, "node.json"),
		[]byte(`[{"name":"lodash","version":"4.17.20"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeDir, "ruby.json"),
		[]byte(`[{"name":"rack","version":"2.2.0"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeDir, "php.json"),
		[]byte(`[{"name":"symfony/http-foundation","version":"5.4.1"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeDir, "rpm.txt"),
		[]byte("openssl\t0\t3.2.2\t3.fc41\tx86_64\tFedora Project\t1700000000\t1234567\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeDir, "find.txt"),
		[]byte("/app/go.mod\n/app/Cargo.lock\n/app/app.deps.json\n/app/app.jar\n"), 0600); err != nil {
		t.Fatal(err)
	}
	writeFakeDockerTar(t, fakeDir, "pyid123456789012", "/app/go.mod",
		"module example.com/app\nrequire github.com/example/mod v1.2.3\n")
	writeFakeDockerTar(t, fakeDir, "pyid123456789012", "/app/Cargo.lock",
		"[[package]]\nname = \"time\"\nversion = \"0.2.22\"\n")
	writeFakeDockerTar(t, fakeDir, "pyid123456789012", "/app/app.deps.json",
		"{\"libraries\":{\"Newtonsoft.Json/12.0.1\":{},\"runtimepack.Microsoft.NETCore.App.Runtime.linux-x64/8.0.0\":{}}}")
	jarData := buildTestJar(t, map[string]string{
		"META-INF/maven/com.example/demo-app/pom.properties": "groupId=com.example\nartifactId=demo-app\nversion=1.0.0\n",
		"BOOT-INF/lib/log4j-core-2.14.1.jar": string(buildTestJar(t, map[string]string{
			"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties": "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n",
		})),
	})
	writeFakeDockerTar(t, fakeDir, "pyid123456789012", "/app/app.jar", string(jarData))
	dockerScript := `#!/bin/sh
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
    cid="${4:-}"
    cmd="${5:-}"
    key="${cid}:${cmd}"
    case "$key" in
      pyid123456789012:python3) cat "$FAKE_DIR/python.json" ;;
      pyid123456789012:node) cat "$FAKE_DIR/node.json" ;;
      pyid123456789012:find) cat "$FAKE_DIR/find.txt" ;;
      polyid1234567890:ruby) cat "$FAKE_DIR/ruby.json" ;;
      polyid1234567890:php) cat "$FAKE_DIR/php.json" ;;
      *) exit 1 ;;
    esac
    ;;
  *)
    exit 1
    ;;
esac
`
	if err := os.WriteFile(filepath.Join(fakeDir, "docker"), []byte(dockerScript), 0700); err != nil {
		t.Fatal(err)
	}
	rpmScript := "#!/bin/sh\ncat \"$FAKE_DIR/rpm.txt\"\n"
	if err := os.WriteFile(filepath.Join(fakeDir, "rpm"), []byte(rpmScript), 0700); err != nil {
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
	checks := []struct {
		key, name, version, source string
	}{
		{"docker:pyapp:pypi:requests:2.19.0", "requests", "2.19.0", "docker-pypi"},
		{"docker:pyapp:npm:lodash:4.17.20", "lodash", "4.17.20", "docker-npm"},
		{"docker:polyglot:rubygems:rack:2.2.0", "rack", "2.2.0", "docker-rubygems"},
		{"docker:polyglot:packagist:symfony/http-foundation:5.4.1", "symfony/http-foundation", "5.4.1", "docker-packagist"},
		{"docker:distroless:deb:openssl:amd64", "openssl", "3.0.13-0ubuntu3", "docker-deb"},
		{"docker:distroless:deb:curl:amd64", "curl", "8.5.0-2ubuntu10.1", "docker-deb"},
		{"docker:stopped-rpm:rpm:openssl:x86_64", "openssl", "3.2.2-3.fc41", "docker-rpm"},
		{"docker:pyapp:golang:github.com/example/mod:v1.2.3", "github.com/example/mod", "v1.2.3", "docker-golang"},
		{"docker:pyapp:cargo:time:0.2.22", "time", "0.2.22", "docker-cargo"},
		{"docker:pyapp:nuget:Newtonsoft.Json:12.0.1", "Newtonsoft.Json", "12.0.1", "docker-nuget"},
		{"docker:pyapp:maven:com.example:demo-app:1.0.0", "com.example:demo-app", "1.0.0", "docker-maven"},
		{"docker:pyapp:maven:org.apache.logging.log4j:log4j-core:2.14.1", "org.apache.logging.log4j:log4j-core", "2.14.1", "docker-maven"},
	}
	for _, check := range checks {
		app, ok := byKey[check.key]
		if !ok {
			t.Fatalf("missing %q in %#v", check.key, apps)
		}
		if app.Name != check.name || app.Version != check.version ||
			app.Source != check.source || !strings.HasPrefix(app.InstallLocation, "docker-pkg:") {
			t.Fatalf("%q app = %#v", check.key, app)
		}
	}
	if _, ok := byKey["docker:polyglot"]; !ok {
		t.Fatalf("missing scratch container metadata: %#v", apps)
	}
}
