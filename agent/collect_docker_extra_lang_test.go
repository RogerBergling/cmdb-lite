package main

import (
	"archive/zip"
	"bytes"
	"testing"
)

func TestManifestLanguageParsers(t *testing.T) {
	goMod := []byte(`module example.com/app

go 1.22

require (
	github.com/example/mod v1.2.3
	golang.org/x/text v0.14.0 // indirect
	example.com/local v0.0.0 => ../local
)

require github.com/single/pkg v2.0.1
`)
	goPkgs := parseGoModPackages(goMod)
	if len(goPkgs) != 3 {
		t.Fatalf("go.mod packages = %#v", goPkgs)
	}
	if goPkgs[0].Name != "github.com/example/mod" || goPkgs[0].Version != "v1.2.3" ||
		goPkgs[1].Name != "golang.org/x/text" || goPkgs[2].Name != "github.com/single/pkg" {
		t.Fatalf("unexpected go.mod packages: %#v", goPkgs)
	}
	vendor := []byte(`# github.com/example/mod v1.2.3
## explicit; go 1.22
github.com/example/mod
# example.com/local v0.0.0 => ../local
`)
	vendorPkgs := parseVendorModules(vendor)
	if len(vendorPkgs) != 1 || vendorPkgs[0].Name != "github.com/example/mod" ||
		vendorPkgs[0].Version != "v1.2.3" {
		t.Fatalf("vendor packages = %#v", vendorPkgs)
	}
	cargo := []byte(`version = 3

[[package]]
name = "time"
version = "0.2.22"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "serde"
version = "1.0.200"
`)
	cargoPkgs := parseCargoLockPackages(cargo)
	if len(cargoPkgs) != 2 || cargoPkgs[0].Name != "time" ||
		cargoPkgs[0].Version != "0.2.22" || cargoPkgs[1].Name != "serde" {
		t.Fatalf("cargo packages = %#v", cargoPkgs)
	}
	deps := []byte(`{
	  "runtimeTarget": {"name": ".NETCoreApp,Version=v8.0"},
	  "libraries": {
	    "Newtonsoft.Json/12.0.1": {"type": "package"},
	    "runtimepack.Microsoft.NETCore.App.Runtime.linux-x64/8.0.0": {"type": "runtimepack"},
	    "Example.App/1.0.0": {"type": "project"}
	  }
	}`)
	depsPkgs := parseDepsJSONPackages(deps)
	if len(depsPkgs) != 2 {
		t.Fatalf("deps packages = %#v", depsPkgs)
	}
	seen := map[string]bool{}
	for _, item := range depsPkgs {
		seen[item.Name+"@"+item.Version] = true
	}
	if !seen["Newtonsoft.Json@12.0.1"] || !seen["Example.App@1.0.0"] {
		t.Fatalf("unexpected deps packages: %#v", depsPkgs)
	}
}

func buildTestJar(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for name, content := range entries {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestMavenJarParser(t *testing.T) {
	nested := buildTestJar(t, map[string]string{
		"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties": "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n",
	})
	fatJar := buildTestJar(t, map[string]string{
		"META-INF/maven/com.example/demo-app/pom.properties": "groupId=com.example\nartifactId=demo-app\nversion=1.0.0\n",
		"BOOT-INF/lib/log4j-core-2.14.1.jar":                 string(nested),
	})
	packages := parseMavenJarPackages(fatJar)
	if len(packages) != 2 {
		t.Fatalf("jar packages = %#v", packages)
	}
	seen := map[string]bool{}
	for _, item := range packages {
		seen[item.Name+"@"+item.Version] = true
	}
	if !seen["com.example:demo-app@1.0.0"] ||
		!seen["org.apache.logging.log4j:log4j-core@2.14.1"] {
		t.Fatalf("unexpected jar packages: %#v", packages)
	}
	if got := parseMavenJarPackages([]byte("not a zip")); len(got) != 0 {
		t.Fatalf("invalid jar parsed: %#v", got)
	}
}
