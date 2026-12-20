package main

import (
	"runtime"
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
	output := `{"ID":"abcdefabcdef","Names":"/web","Image":"nginx:1.25.3","Labels":"org.opencontainers.image.vendor=NGINX,org.opencontainers.image.version=1.25.3"}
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
		web.InstallLocation != "container web \u00b7 nginx:1.25.3" {
		t.Fatalf("unexpected nginx app: %#v", web)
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
