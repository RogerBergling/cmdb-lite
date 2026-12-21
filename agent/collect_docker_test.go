package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

func TestParseDockerImageReference(t *testing.T) {
	cases := []struct {
		ref  string
		repo string
		tag  string
	}{
		{"nginx:1.25.3", "nginx", "1.25.3"},
		{"docker.io/library/nginx:1.25.3-alpine", "nginx", "1.25.3-alpine"},
		{"grafana/grafana:11.2.0", "grafana/grafana", "11.2.0"},
		{"ghcr.io/acme/tool:v2.1.0", "ghcr.io/acme/tool", "v2.1.0"},
		{"localhost:5000/team/app:1.4", "localhost:5000/team/app", "1.4"},
		{"nextcloud@sha256:deadbeef", "nextcloud", ""},
		{"sha256:deadbeef", "", ""},
	}
	for _, test := range cases {
		repo, tag := parseDockerImageReference(test.ref)
		if repo != test.repo || tag != test.tag {
			t.Errorf("parseDockerImageReference(%q) = %q,%q, want %q,%q",
				test.ref, repo, tag, test.repo, test.tag)
		}
	}
	for input, want := range map[string]string{
		"v1.25.3": "1.25.3", "16.4-bookworm": "16.4", "latest": "",
		"stable": "", "3.19.1": "3.19.1", "": "",
	} {
		if got := dockerTagVersion(input); got != want {
			t.Errorf("dockerTagVersion(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestParseDockerPSOutput(t *testing.T) {
	output := `{"ID":"abcdefabcdef","Names":"/web","Image":"nginx:1.25.3","ImageID":"sha256:abc123","State":"running","Status":"Up 2 hours","Labels":"org.opencontainers.image.vendor=NGINX,org.opencontainers.image.version=1.25.3,com.docker.compose.project=shop,com.docker.compose.service=web,io.kubernetes.pod.namespace=prod,io.kubernetes.pod.name=web-0"}
{"ID":"123456123456","Names":"grafana","Image":"grafana/grafana:11.2.0","Labels":""}
{"ID":"999999999999","Names":"tool","Image":"ghcr.io/acme/tool:v2.1.0","Labels":""}
{"ID":"777777777777","Names":"cloud","Image":"nextcloud@sha256:deadbeef","Labels":"org.opencontainers.image.version=30.0.2"}
not-json
{"ID":"888888888888","Names":"dangling","Image":"sha256:deadbeef","Labels":""}
`
	apps, errs := parseDockerPSOutput(output)
	if len(errs) != 1 {
		t.Fatalf("errors = %#v", errs)
	}
	if len(apps) != 4 {
		t.Fatalf("apps = %#v", apps)
	}
	arch := normalizedArchitecture(runtime.GOARCH)
	web := apps[0]
	if web.Key != "docker:web" || web.Name != "nginx (web)" ||
		web.Version != "1.25.3" || web.Publisher != "NGINX" ||
		web.Source != "docker" || web.SourcePackage != "nginx" ||
		web.SourceVersion != "1.25.3" || web.Architecture != arch ||
		!strings.HasPrefix(web.InstallLocation, "docker-meta:") {
		t.Fatalf("unexpected nginx app: %#v", web)
	}
	var webMeta dockerContainerMeta
	if err := json.Unmarshal([]byte(strings.TrimPrefix(web.InstallLocation,
		"docker-meta:")), &webMeta); err != nil {
		t.Fatal(err)
	}
	if webMeta.Container != "web" || webMeta.Repo != "nginx" ||
		webMeta.Tag != "1.25.3" || webMeta.State != "running" ||
		webMeta.ContainerID != "abcdefabcdef" ||
		webMeta.ImageDigest != "sha256:abc123" ||
		webMeta.ComposeProject != "shop" || webMeta.ComposeService != "web" ||
		webMeta.K8sNamespace != "prod" || webMeta.K8sPod != "web-0" {
		t.Fatalf("unexpected nginx container metadata: %#v", webMeta)
	}
	if apps[1].Key != "docker:grafana" ||
		apps[1].Name != "grafana/grafana (grafana)" ||
		apps[1].Publisher != "grafana" ||
		apps[1].SourcePackage != "grafana/grafana" {
		t.Fatalf("unexpected grafana app: %#v", apps[1])
	}
	if apps[2].SourcePackage != "ghcr.io/acme/tool" ||
		apps[2].Version != "2.1.0" || apps[2].Publisher != "acme" {
		t.Fatalf("unexpected custom registry app: %#v", apps[2])
	}
	if apps[3].SourcePackage != "nextcloud" || apps[3].Version != "30.0.2" ||
		apps[3].SourceVersion != "30.0.2" {
		t.Fatalf("unexpected label-version app: %#v", apps[3])
	}
}

func TestParseDockerOSReleaseAndAPK(t *testing.T) {
	info := parseDockerOSRelease([]byte(`NAME="Alpine Linux"
PRETTY_NAME="Alpine Linux v3.19"
ID=alpine
VERSION_ID=3.19.1
`))
	if info.ID != "alpine" || info.Name != "Alpine Linux v3.19" ||
		info.Version != "3.19.1" {
		t.Fatalf("unexpected os-release: %#v", info)
	}
	info = parseDockerOSRelease([]byte("PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n"))
	if info.ID != "ubuntu" || info.Codename != "noble" ||
		info.Version != "24.04" || dockerPackageManager(info) != "deb" {
		t.Fatalf("unexpected Ubuntu os-release: %#v", info)
	}
	if dockerPackageManager(dockerOSInfo{ID: "fedora"}) != "rpm" ||
		dockerPackageManager(dockerOSInfo{ID: "debian"}) != "deb" ||
		dockerPackageManager(dockerOSInfo{ID: "scratch"}) != "" {
		t.Fatal("unexpected package manager mapping")
	}
	apk := `C:Q1
P:musl
V:1.2.4-r2
A:x86_64
S:400000
I:600000
m:Timo Teras <timo@iki.fi>
o:musl
`
	apk += "\n" + `C:Q2
P:busybox
V:1.36.1-r29
A:x86_64
o:busybox
`
	apps, errs := parseAPKInstalled([]byte(apk))
	if len(errs) != 0 || len(apps) != 2 {
		t.Fatalf("apk apps=%#v errs=%#v", apps, errs)
	}
	if apps[0].Key != "apk:musl:x86_64" || apps[0].Name != "musl" ||
		apps[0].Version != "1.2.4-r2" || apps[0].Source != "apk" ||
		apps[0].SourcePackage != "musl" || apps[0].SizeKB != 585 ||
		apps[0].Publisher != "Timo Teras <timo@iki.fi>" {
		t.Fatalf("unexpected musl apk app: %#v", apps[0])
	}
}

func TestDockerPackageArchiveAndScope(t *testing.T) {
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	content := []byte("Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.13-0ubuntu3\n\n")
	if err := writer.WriteHeader(&tar.Header{Name: "status", Mode: 0600, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	entry, err := extractDockerArchiveEntry(&archive, 1024)
	if err != nil || string(entry.data) != string(content) {
		t.Fatalf("archive extract = %q, %v", entry.data, err)
	}
	var linkArchive bytes.Buffer
	linkWriter := tar.NewWriter(&linkArchive)
	if err := linkWriter.WriteHeader(&tar.Header{Name: "os-release", Typeflag: tar.TypeSymlink, Linkname: "../usr/lib/os-release"}); err != nil {
		t.Fatal(err)
	}
	if err := linkWriter.Close(); err != nil {
		t.Fatal(err)
	}
	linkEntry, err := extractDockerArchiveEntry(&linkArchive, 1024)
	if err != nil || linkEntry.linkTarget != "../usr/lib/os-release" {
		t.Fatalf("symlink extract = %#v, %v", linkEntry, err)
	}

	container := dockerContainer{name: "web", image: "ubuntu:24.04", id: "abc123"}
	info := dockerOSInfo{ID: "ubuntu", Name: "Ubuntu 24.04.1 LTS", Version: "24.04", Codename: "noble"}
	packages, _ := parseDpkgStatus(strings.NewReader(
		"Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.13-0ubuntu3\n\n"))
	scoped := scopeDockerPackageApps(container, info, packages)
	if len(scoped) != 1 {
		t.Fatalf("scoped = %#v", scoped)
	}
	app := scoped[0]
	if app.Key != "docker:web:deb:openssl:amd64" || app.Source != "docker-deb" ||
		app.Name != "openssl" || app.Version != "3.0.13-0ubuntu3" ||
		!strings.HasPrefix(app.InstallLocation, "docker-pkg:") {
		t.Fatalf("unexpected scoped app: %#v", app)
	}
	var meta dockerPackageMeta
	if err := json.Unmarshal([]byte(strings.TrimPrefix(app.InstallLocation, "docker-pkg:")), &meta); err != nil {
		t.Fatal(err)
	}
	if meta.Container != "web" || meta.Image != "ubuntu:24.04" ||
		meta.OSID != "ubuntu" || meta.OSVersion != "24.04" ||
		meta.Codename != "noble" {
		t.Fatalf("unexpected docker package metadata: %#v", meta)
	}
	longKey := dockerScopedPackageKey(strings.Repeat("c", 200), "deb:"+strings.Repeat("p", 200))
	if len(longKey) > 255 || !strings.HasPrefix(longKey, "docker:") {
		t.Fatalf("long key = %q", longKey)
	}
}
