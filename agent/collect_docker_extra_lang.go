package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"strings"
	"time"
)

const (
	dockerExtraFindTimeout     = 15 * time.Second
	dockerExtraReadTimeout     = 15 * time.Second
	dockerMaxExtraManifestSize = 4 << 20
	dockerMaxDepsJSONSize      = 8 << 20
	dockerMaxGoModSize         = 1 << 20
	dockerMaxJarBytes          = 128 << 20
	dockerMaxNestedJarBytes    = 64 << 20
	dockerMaxExtraFiles        = 200
	dockerMaxJarFiles          = 80
	dockerMaxJarPackages       = 4000
)

type dockerExtraFile struct {
	path string
	kind string
}

func dockerDiscoverExtraFiles(ctx context.Context, binary, containerID string) ([]dockerExtraFile, error) {
	args := []string{
		"find", "/app", "/opt", "/srv", "/workspace", "/usr/src", "/var/www",
		"/usr/local", "/home", "-maxdepth", "4", "(",
		"-name", "node_modules", "-o", "-name", ".git", "-o", "-name", ".venv",
		"-o", "-name", "venv", "-o", "-name", "site-packages",
		")", "-prune", "-o", "(",
		"-name", "go.mod", "-o", "-name", "modules.txt", "-o", "-name", "Cargo.lock",
		"-o", "-name", "*.deps.json", "-o", "-name", "*.jar",
		")", "-type", "f", "-print",
	}
	output, err := dockerExecCaptureTolerant(ctx, binary, containerID,
		dockerExtraFindTimeout, args...)
	if err != nil {
		return nil, err
	}
	files := make([]dockerExtraFile, 0)
	jars := 0
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(output), "\n") {
		p := strings.TrimSpace(strings.TrimRight(line, "\r"))
		if p == "" || len(p) > 900 || strings.ContainsAny(p, "\x00\r\n") {
			continue
		}
		if !strings.HasPrefix(p, "/") || seen[p] {
			continue
		}
		seen[p] = true
		base := path.Base(p)
		lower := strings.ToLower(p)
		kind := ""
		switch {
		case base == "go.mod":
			kind = "gomod"
		case base == "Cargo.lock":
			kind = "cargo-lock"
		case base == "modules.txt" && strings.HasSuffix(lower, "/vendor/modules.txt"):
			kind = "vendor-modules"
		case strings.HasSuffix(strings.ToLower(base), ".deps.json"):
			kind = "deps-json"
		case strings.HasSuffix(strings.ToLower(base), ".jar"):
			if jars >= dockerMaxJarFiles {
				continue
			}
			jars++
			kind = "jar"
		default:
			continue
		}
		if len(files) >= dockerMaxExtraFiles {
			break
		}
		files = append(files, dockerExtraFile{path: p, kind: kind})
	}
	return files, nil
}

func dockerReadExtraFile(ctx context.Context, binary, containerID, containerPath string,
	maxBytes int64) ([]byte, error) {
	subctx, cancel := context.WithTimeout(ctx, dockerExtraReadTimeout)
	defer cancel()
	return readDockerFile(subctx, binary, containerID, containerPath, maxBytes)
}

func isGoModuleVersion(value string) bool {
	return len(value) > 1 && value[0] == 'v' && value[1] >= '0' && value[1] <= '9'
}

func parseGoModPackages(content []byte) []dockerLanguagePackage {
	var out []dockerLanguagePackage
	inRequire := false
	for _, raw := range strings.Split(string(content), "\n") {
		line := strings.TrimSpace(raw)
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if inRequire {
			if line == ")" {
				inRequire = false
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 && isGoModuleVersion(fields[1]) &&
				!strings.Contains(line, "=>") {
				out = append(out, dockerLanguagePackage{Name: fields[0], Version: fields[1]})
			}
			continue
		}
		if strings.HasPrefix(line, "require ") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "require "))
			if rest == "(" {
				inRequire = true
				continue
			}
			fields := strings.Fields(rest)
			if len(fields) >= 2 && isGoModuleVersion(fields[1]) &&
				!strings.Contains(rest, "=>") {
				out = append(out, dockerLanguagePackage{Name: fields[0], Version: fields[1]})
			}
		}
	}
	return out
}

func parseVendorModules(content []byte) []dockerLanguagePackage {
	var out []dockerLanguagePackage
	for _, raw := range strings.Split(string(content), "\n") {
		line := strings.TrimSpace(raw)
		if !strings.HasPrefix(line, "# ") || strings.Contains(line, "=>") {
			continue
		}
		fields := strings.Fields(strings.TrimSpace(line[2:]))
		if len(fields) >= 2 && isGoModuleVersion(fields[1]) {
			out = append(out, dockerLanguagePackage{Name: fields[0], Version: fields[1]})
		}
	}
	return out
}

func parseCargoLockPackages(content []byte) []dockerLanguagePackage {
	var out []dockerLanguagePackage
	var name, version string
	flush := func() {
		if name != "" && version != "" {
			out = append(out, dockerLanguagePackage{Name: name, Version: version})
		}
		name, version = "", ""
	}
	unquote := func(value string) string {
		value = strings.TrimSpace(value)
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			value = value[1 : len(value)-1]
		}
		return strings.TrimSpace(value)
	}
	for _, raw := range strings.Split(string(content), "\n") {
		line := strings.TrimSpace(raw)
		if line == "[[package]]" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "name =") {
			name = unquote(strings.TrimSpace(strings.TrimPrefix(line, "name =")))
		} else if strings.HasPrefix(line, "version =") {
			version = unquote(strings.TrimSpace(strings.TrimPrefix(line, "version =")))
		}
	}
	flush()
	return out
}

func parseDepsJSONPackages(content []byte) []dockerLanguagePackage {
	var doc struct {
		Libraries map[string]json.RawMessage `json:"libraries"`
	}
	if err := json.Unmarshal(content, &doc); err != nil {
		return nil
	}
	out := make([]dockerLanguagePackage, 0, len(doc.Libraries))
	for key := range doc.Libraries {
		idx := strings.LastIndex(key, "/")
		if idx <= 0 || idx+1 >= len(key) {
			continue
		}
		name := strings.TrimSpace(key[:idx])
		version := strings.TrimSpace(key[idx+1:])
		if name == "" || version == "" || strings.HasPrefix(strings.ToLower(name), "runtimepack.") {
			continue
		}
		out = append(out, dockerLanguagePackage{Name: name, Version: version})
	}
	return out
}

func parseMavenProperties(content []byte) (string, string, bool) {
	values := make(map[string]string)
	for _, raw := range strings.Split(string(content), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		values[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	group := values["groupId"]
	artifact := values["artifactId"]
	version := values["version"]
	if artifact == "" || version == "" {
		return "", "", false
	}
	name := artifact
	if group != "" {
		name = group + ":" + artifact
	}
	return name, version, true
}

func readZipEntryBounded(file *zip.File, maxBytes int64) ([]byte, error) {
	if file == nil || file.UncompressedSize64 > uint64(maxBytes) {
		return nil, fmt.Errorf("zip entry exceeds size limit")
	}
	reader, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("zip entry exceeds size limit")
	}
	return data, nil
}

func parseMavenPomPropertiesFromZip(data []byte, limit int) []dockerLanguagePackage {
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil
	}
	var out []dockerLanguagePackage
	for _, file := range reader.File {
		if file.FileInfo().IsDir() || len(out) >= limit {
			continue
		}
		if !strings.HasSuffix(strings.ToLower(file.Name), "pom.properties") {
			continue
		}
		raw, err := readZipEntryBounded(file, 64<<10)
		if err != nil {
			continue
		}
		name, version, ok := parseMavenProperties(raw)
		if ok {
			out = append(out, dockerLanguagePackage{Name: name, Version: version})
		}
	}
	return out
}

func parseMavenJarPackages(data []byte) []dockerLanguagePackage {
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil
	}
	var out []dockerLanguagePackage
	for _, file := range reader.File {
		if file.FileInfo().IsDir() || len(out) >= dockerMaxJarPackages {
			continue
		}
		lower := strings.ToLower(file.Name)
		switch {
		case strings.HasSuffix(lower, "pom.properties"):
			raw, err := readZipEntryBounded(file, 64<<10)
			if err == nil {
				if name, version, ok := parseMavenProperties(raw); ok {
					out = append(out, dockerLanguagePackage{Name: name, Version: version})
				}
			}
		case strings.HasSuffix(lower, ".jar") &&
			(strings.Contains(lower, "boot-inf/lib/") ||
				strings.Contains(lower, "web-inf/lib/")):
			if file.UncompressedSize64 > uint64(dockerMaxNestedJarBytes) {
				continue
			}
			raw, err := readZipEntryBounded(file, dockerMaxNestedJarBytes)
			if err != nil {
				continue
			}
			out = append(out, parseMavenPomPropertiesFromZip(raw,
				dockerMaxJarPackages-len(out))...)
		}
	}
	return out
}

func readDockerExtraLanguagePackages(ctx context.Context, binary, containerID string,
	apps []Application, seen map[string]bool) []Application {
	files, err := dockerDiscoverExtraFiles(ctx, binary, containerID)
	if err != nil || len(files) == 0 {
		return apps
	}
	for _, file := range files {
		if ctx.Err() != nil || len(apps) >= dockerMaxTotalLanguagePackages {
			break
		}
		limit := int64(dockerMaxExtraManifestSize)
		switch file.kind {
		case "gomod":
			limit = dockerMaxGoModSize
		case "deps-json":
			limit = dockerMaxDepsJSONSize
		case "jar":
			limit = dockerMaxJarBytes
		}
		raw, err := dockerReadExtraFile(ctx, binary, containerID, file.path, limit)
		if err != nil || len(raw) == 0 {
			continue
		}
		var packages []dockerLanguagePackage
		var source string
		switch file.kind {
		case "gomod":
			source = "golang"
			packages = parseGoModPackages(raw)
		case "vendor-modules":
			source = "golang"
			packages = parseVendorModules(raw)
		case "cargo-lock":
			source = "cargo"
			packages = parseCargoLockPackages(raw)
		case "deps-json":
			source = "nuget"
			packages = parseDepsJSONPackages(raw)
		case "jar":
			source = "maven"
			packages = parseMavenJarPackages(raw)
		default:
			continue
		}
		if len(packages) > dockerMaxLanguagePackages {
			packages = packages[:dockerMaxLanguagePackages]
		}
		apps = appendDockerLanguageApps(apps, seen, source, packages)
	}
	return apps
}
