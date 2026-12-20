package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	dockerPackageInstallPrefix = "docker-pkg:"
	dockerMaxContainersToScan  = 128
	dockerPackageWorkers       = 4
	dockerMaxPackageBytes      = 32 << 20
	dockerMaxOSReleaseBytes    = 64 << 10
	dockerRPMQuery             = "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{VENDOR}\t%{INSTALLTIME}\t%{SIZE}\n"
)

var dockerTagVersionPattern = regexp.MustCompile(`(?i)^v?(\d+(?:\.\d+){0,4}(?:[a-z]\d*)?)`)

type dockerPSRecord struct {
	ID      string `json:"ID"`
	Names   string `json:"Names"`
	Image   string `json:"Image"`
	ImageID string `json:"ImageID"`
	Labels  string `json:"Labels"`
	State   string `json:"State"`
}

type dockerContainer struct {
	record        dockerPSRecord
	id            string
	name          string
	image         string
	repo          string
	tag           string
	displayName   string
	version       string
	sourceVersion string
	publisher     string
	installLoc    string
	state         string
}

type dockerOSInfo struct {
	ID       string
	Name     string
	Version  string
	Codename string
}

type dockerPackageMeta struct {
	Container    string `json:"container"`
	Image        string `json:"image"`
	OSID         string `json:"os_id"`
	OSName       string `json:"os_name"`
	OSVersion    string `json:"os_version"`
	Codename     string `json:"codename,omitempty"`
	Architecture string `json:"arch,omitempty"`
}

type dockerArchiveEntry struct {
	data       []byte
	linkTarget string
}

func dockerNormalizeRepository(repo string) string {
	repo = strings.TrimSpace(repo)
	if index := strings.Index(repo, "@"); index >= 0 {
		repo = repo[:index]
	}
	lastSlash := strings.LastIndex(repo, "/")
	if lastColon := strings.LastIndex(repo, ":"); lastColon > lastSlash {
		repo = repo[:lastColon]
	}
	lower := strings.ToLower(repo)
	for _, prefix := range []string{
		"docker.io/", "index.docker.io/", "registry-1.docker.io/",
	} {
		if strings.HasPrefix(lower, prefix) {
			repo = repo[len(prefix):]
			lower = lower[len(prefix):]
			break
		}
	}
	if strings.HasPrefix(lower, "library/") {
		repo = repo[len("library/"):]
	}
	return strings.ToLower(strings.Trim(repo, "/"))
}

func parseDockerImageReference(ref string) (string, string) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", ""
	}
	withoutDigest := ref
	if index := strings.Index(withoutDigest, "@"); index >= 0 {
		withoutDigest = withoutDigest[:index]
	}
	tag := ""
	lastSlash := strings.LastIndex(withoutDigest, "/")
	if lastColon := strings.LastIndex(withoutDigest, ":"); lastColon > lastSlash {
		tag = cleanText(withoutDigest[lastColon+1:], 255)
		withoutDigest = withoutDigest[:lastColon]
	}
	repo := dockerNormalizeRepository(withoutDigest)
	if strings.HasPrefix(repo, "sha256") {
		return "", ""
	}
	return repo, tag
}

func dockerTagVersion(tag string) string {
	tag = strings.TrimSpace(tag)
	if tag == "" {
		return ""
	}
	match := dockerTagVersionPattern.FindStringSubmatch(tag)
	if len(match) == 2 {
		return match[1]
	}
	return ""
}

func dockerLabelValue(labels, key string) string {
	for _, part := range strings.Split(labels, ",") {
		name, value, found := strings.Cut(part, "=")
		if found && strings.EqualFold(strings.TrimSpace(name), key) {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func dockerRepositoryPublisher(repo string) string {
	parts := strings.Split(repo, "/")
	if len(parts) < 2 {
		return ""
	}
	first := parts[0]
	if strings.ContainsAny(first, ".:") || strings.EqualFold(first, "localhost") {
		if len(parts) >= 3 {
			return cleanText(parts[1], 255)
		}
		return ""
	}
	return cleanText(first, 255)
}

func parseDockerContainers(output string) ([]dockerContainer, []string) {
	var containers []dockerContainer
	var errs []string
	malformed := 0
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if line == "" {
			continue
		}
		var record dockerPSRecord
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			malformed++
			continue
		}
		containerID := cleanText(record.ID, 127)
		containerName := ""
		if names := strings.Split(record.Names, ","); len(names) > 0 {
			containerName = cleanText(strings.TrimPrefix(strings.TrimSpace(names[0]), "/"), 255)
		}
		if containerName == "" {
			if len(containerID) > 12 {
				containerName = containerID[:12]
			} else {
				containerName = containerID
			}
		}
		if containerName == "" {
			malformed++
			continue
		}
		repo, tag := parseDockerImageReference(record.Image)
		if repo == "" {
			malformed++
			continue
		}
		labelVersion := cleanText(dockerLabelValue(record.Labels,
			"org.opencontainers.image.version"), 255)
		if labelVersion == "" {
			labelVersion = cleanText(dockerLabelValue(record.Labels,
				"org.label-schema.version"), 255)
		}
		numeric := dockerTagVersion(tag)
		if numeric == "" {
			numeric = dockerTagVersion(labelVersion)
		}
		version := numeric
		if version == "" {
			if labelVersion != "" {
				version = labelVersion
			} else {
				version = tag
			}
		}
		sourceVersion := tag
		if sourceVersion == "" {
			sourceVersion = labelVersion
		}
		publisher := cleanText(dockerLabelValue(record.Labels,
			"org.opencontainers.image.vendor"), 255)
		if publisher == "" {
			publisher = dockerRepositoryPublisher(repo)
		}
		imageRef := cleanText(record.Image, 255)
		containers = append(containers, dockerContainer{
			record:        record,
			id:            containerID,
			name:          containerName,
			image:         imageRef,
			repo:          repo,
			tag:           tag,
			displayName:   cleanText(repo+" ("+containerName+")", 511),
			version:       cleanText(version, 255),
			sourceVersion: cleanText(sourceVersion, 255),
			publisher:     publisher,
			installLoc:    cleanText("container "+containerName+" \u00b7 "+imageRef, 1023),
			state:         cleanText(record.State, 31),
		})
	}
	if malformed > 0 {
		errs = append(errs, "ignored "+strconv.Itoa(malformed)+" malformed Docker container entries")
	}
	return containers, errs
}

func dockerContainerMetadataApp(container dockerContainer) Application {
	arch := normalizedArchitecture(runtime.GOARCH)
	return Application{
		Key:             cleanText("docker:"+container.name, 255),
		Name:            container.displayName,
		Version:         container.version,
		Publisher:       container.publisher,
		Source:          "docker",
		SourcePackage:   cleanText(container.repo, 255),
		SourceVersion:   container.sourceVersion,
		Architecture:    arch,
		InstallLocation: container.installLoc,
	}
}

func parseDockerPSOutput(output string) ([]Application, []string) {
	containers, errs := parseDockerContainers(output)
	apps := make([]Application, 0, len(containers))
	for _, container := range containers {
		apps = append(apps, dockerContainerMetadataApp(container))
	}
	return apps, errs
}

func dockerPackageManager(info dockerOSInfo) string {
	id := strings.ToLower(strings.TrimSpace(info.ID))
	switch id {
	case "ubuntu", "debian", "linuxmint", "pop", "raspbian", "kali":
		return "deb"
	case "alpine":
		return "apk"
	case "fedora", "rhel", "redhat", "centos", "rocky", "almalinux", "ol",
		"amzn", "opensuse", "opensuse-leap", "opensuse-tumbleweed",
		"sles", "sle", "suse":
		return "rpm"
	}
	name := strings.ToLower(info.Name + " " + id)
	switch {
	case strings.Contains(name, "ubuntu") || strings.Contains(name, "debian"):
		return "deb"
	case strings.Contains(name, "alpine"):
		return "apk"
	case strings.Contains(name, "fedora") || strings.Contains(name, "red hat") ||
		strings.Contains(name, "centos") || strings.Contains(name, "rocky") ||
		strings.Contains(name, "almalinux") || strings.Contains(name, "suse"):
		return "rpm"
	default:
		return ""
	}
}

func parseDockerOSRelease(content []byte) dockerOSInfo {
	values := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 16<<10), 64<<10)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		values[strings.TrimSpace(key)] = strings.Trim(strings.TrimSpace(value), `"'`)
	}
	id := cleanText(strings.ToLower(values["ID"]), 32)
	name := cleanText(values["PRETTY_NAME"], 127)
	if name == "" {
		name = cleanText(values["NAME"], 127)
	}
	if name == "" {
		name = id
	}
	version := cleanText(values["VERSION_ID"], 64)
	if version == "" {
		version = cleanText(values["VERSION"], 64)
	}
	codename := cleanText(values["VERSION_CODENAME"], 64)
	if codename == "" {
		codename = cleanText(values["UBUNTU_CODENAME"], 64)
	}
	return dockerOSInfo{ID: id, Name: name, Version: version, Codename: codename}
}

func parseAPKInstalled(content []byte) ([]Application, []string) {
	var apps []Application
	malformed := 0
	fields := make(map[string]string)
	flush := func() {
		if len(fields) == 0 {
			return
		}
		name := cleanText(fields["P"], 511)
		version := cleanText(fields["V"], 255)
		arch := cleanText(fields["A"], 31)
		if name != "" && version != "" {
			if arch == "" {
				arch = "noarch"
			}
			origin := cleanText(fields["o"], 255)
			if origin == "" {
				origin = name
			}
			sizeKB := int64(0)
			for _, key := range []string{"I", "S"} {
				if parsed, err := strconv.ParseInt(strings.TrimSpace(fields[key]), 10, 64); err == nil && parsed > 0 {
					sizeKB = parsed / 1024
					break
				}
			}
			apps = append(apps, Application{
				Key:           "apk:" + name + ":" + arch,
				Name:          name,
				Version:       version,
				Publisher:     cleanText(fields["m"], 255),
				Source:        "apk",
				SourcePackage: origin,
				SourceVersion: version,
				Architecture:  arch,
				SizeKB:        sizeKB,
			})
		} else {
			malformed++
		}
		fields = make(map[string]string)
	}
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			flush()
			continue
		}
		key, value, found := strings.Cut(line, ":")
		if !found || len(key) != 1 {
			continue
		}
		fields[key] = strings.TrimSpace(value)
	}
	flush()
	var errs []string
	if malformed > 0 {
		errs = append(errs, fmt.Sprintf("ignored %d malformed apk records", malformed))
	}
	if len(apps) == 0 && len(errs) == 0 {
		errs = append(errs, "apk database contained no packages")
	}
	return apps, errs
}

func extractDockerArchiveEntry(reader io.Reader, maxBytes int64) (dockerArchiveEntry, error) {
	tarReader := tar.NewReader(reader)
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			return dockerArchiveEntry{}, fmt.Errorf("archive contains no file")
		}
		if err != nil {
			return dockerArchiveEntry{}, err
		}
		switch header.Typeflag {
		case tar.TypeReg, tar.TypeRegA:
			data, err := io.ReadAll(io.LimitReader(tarReader, maxBytes+1))
			if err != nil {
				return dockerArchiveEntry{}, err
			}
			if int64(len(data)) > maxBytes {
				return dockerArchiveEntry{}, fmt.Errorf("file exceeds %d bytes", maxBytes)
			}
			return dockerArchiveEntry{data: data}, nil
		case tar.TypeSymlink:
			return dockerArchiveEntry{linkTarget: header.Linkname}, nil
		}
	}
}

func dockerCPFile(ctx context.Context, binary, containerID, containerPath string, maxBytes int64) (dockerArchiveEntry, error) {
	command := exec.CommandContext(ctx, binary, "cp", containerID+":"+containerPath, "-")
	command.Env = append(os.Environ(), "LC_ALL=C")
	stdout, err := command.StdoutPipe()
	if err != nil {
		return dockerArchiveEntry{}, err
	}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		return dockerArchiveEntry{}, err
	}
	maxArchive := maxBytes + (4 << 20)
	entry, parseErr := extractDockerArchiveEntry(io.LimitReader(stdout, maxArchive), maxBytes)
	if parseErr != nil {
		_ = command.Process.Kill()
	} else {
		_, _ = io.Copy(io.Discard, io.LimitReader(stdout, 1<<20))
	}
	waitErr := command.Wait()
	if ctx.Err() != nil {
		return dockerArchiveEntry{}, ctx.Err()
	}
	if waitErr != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return dockerArchiveEntry{}, fmt.Errorf("docker cp %s failed: %v: %s", containerPath, waitErr, detail)
		}
		return dockerArchiveEntry{}, fmt.Errorf("docker cp %s failed: %v", containerPath, waitErr)
	}
	if parseErr != nil {
		return dockerArchiveEntry{}, parseErr
	}
	return entry, nil
}

func readDockerFile(ctx context.Context, binary, containerID, containerPath string, maxBytes int64) ([]byte, error) {
	target := containerPath
	for depth := 0; depth < 4; depth++ {
		entry, err := dockerCPFile(ctx, binary, containerID, target, maxBytes)
		if err != nil {
			return nil, err
		}
		if entry.linkTarget == "" {
			return entry.data, nil
		}
		if strings.HasPrefix(entry.linkTarget, "/") {
			target = path.Clean(entry.linkTarget)
		} else {
			target = path.Clean(path.Join(path.Dir(target), entry.linkTarget))
		}
	}
	return nil, fmt.Errorf("too many symlinks reading %s", containerPath)
}

func readDockerOSInfo(ctx context.Context, binary, containerID string) (dockerOSInfo, error) {
	data, err := readDockerFile(ctx, binary, containerID, "/etc/os-release", dockerMaxOSReleaseBytes)
	if err != nil {
		data, err = readDockerFile(ctx, binary, containerID, "/usr/lib/os-release", dockerMaxOSReleaseBytes)
	}
	if err != nil {
		return dockerOSInfo{}, err
	}
	info := parseDockerOSRelease(data)
	if info.ID == "" && info.Name == "" {
		return dockerOSInfo{}, fmt.Errorf("os-release contained no distribution identity")
	}
	return info, nil
}

func readDockerRPMQuery(ctx context.Context, binary, containerID string) ([]Application, []string) {
	command := exec.CommandContext(ctx, binary, "exec", "-e", "LC_ALL=C",
		containerID, "rpm", "-qa", "--qf", dockerRPMQuery)
	command.Env = append(os.Environ(), "LC_ALL=C")
	output, err := command.Output()
	if err != nil {
		return nil, nil
	}
	return parseRPMOutput(string(output))
}

func readDockerContainerPackages(ctx context.Context, binary string,
	container dockerContainer, info dockerOSInfo) ([]Application, []string) {
	switch dockerPackageManager(info) {
	case "deb":
		data, err := readDockerFile(ctx, binary, container.id,
			"/var/lib/dpkg/status", dockerMaxPackageBytes)
		if err != nil {
			return nil, nil
		}
		return parseDpkgStatus(bytes.NewReader(data))
	case "apk":
		data, err := readDockerFile(ctx, binary, container.id,
			"/lib/apk/db/installed", dockerMaxPackageBytes)
		if err != nil {
			return nil, nil
		}
		return parseAPKInstalled(data)
	case "rpm":
		if !strings.EqualFold(container.state, "running") {
			return nil, nil
		}
		return readDockerRPMQuery(ctx, binary, container.id)
	default:
		return nil, nil
	}
}

func dockerScopedPackageKey(containerName, originalKey string) string {
	raw := "docker:" + containerName + ":" + originalKey
	if len(raw) <= 255 {
		return cleanText(raw, 255)
	}
	sum := sha256.Sum256([]byte(containerName + "\x00" + originalKey))
	prefix := cleanText(containerName, 80)
	short := "docker:" + prefix + ":" + hex.EncodeToString(sum[:16])
	return cleanText(short, 255)
}

func scopeDockerPackageApps(container dockerContainer, info dockerOSInfo,
	packages []Application) []Application {
	if len(packages) == 0 {
		return nil
	}
	meta := dockerPackageMeta{
		Container:    cleanText(container.name, 120),
		Image:        cleanText(container.image, 180),
		OSID:         cleanText(info.ID, 24),
		OSName:       cleanText(info.Name, 96),
		OSVersion:    cleanText(info.Version, 48),
		Codename:     cleanText(info.Codename, 48),
		Architecture: normalizedArchitecture(runtime.GOARCH),
	}
	payload, err := json.Marshal(meta)
	if err != nil {
		return nil
	}
	installLocation := dockerPackageInstallPrefix + string(payload)
	if len(installLocation) > 1023 {
		return nil
	}
	apps := make([]Application, 0, len(packages))
	for _, packageApp := range packages {
		if packageApp.Name == "" || packageApp.Version == "" || packageApp.Source == "" {
			continue
		}
		packageApp.Key = dockerScopedPackageKey(container.name, packageApp.Key)
		packageApp.Source = "docker-" + packageApp.Source
		packageApp.InstallLocation = installLocation
		apps = append(apps, packageApp)
	}
	return apps
}

func readDockerApps(ctx context.Context) ([]Application, []string) {
	binary, err := exec.LookPath("docker")
	if err != nil {
		return nil, nil
	}
	command := exec.CommandContext(ctx, binary, "ps", "--all", "--no-trunc",
		"--format", "{{json .}}")
	command.Env = append(os.Environ(), "LC_ALL=C")
	output, err := command.Output()
	if err != nil {
		if ctx.Err() != nil {
			return nil, []string{"Docker container query timed out or was cancelled"}
		}
		/*
		 * Docker is an optional collector. Do not mark the complete report
		 * partial when the daemon is stopped or the unprivileged agent has no
		 * access to the Docker socket.
		 */
		return nil, nil
	}
	containers, errs := parseDockerContainers(string(output))
	apps := make([]Application, 0, len(containers))
	var scanTargets []dockerContainer
	for _, container := range containers {
		apps = append(apps, dockerContainerMetadataApp(container))
		if container.id != "" {
			scanTargets = append(scanTargets, container)
		}
	}
	sort.Slice(scanTargets, func(i, j int) bool {
		return scanTargets[i].name < scanTargets[j].name
	})
	if len(scanTargets) > dockerMaxContainersToScan {
		errs = append(errs, fmt.Sprintf(
			"Docker package scan limited to %d of %d containers",
			dockerMaxContainersToScan, len(scanTargets)))
		scanTargets = scanTargets[:dockerMaxContainersToScan]
	}
	if len(scanTargets) == 0 {
		if ctx.Err() != nil {
			errs = append(errs, "Docker container package scan timed out or was cancelled")
		}
		return apps, errs
	}
	type dockerScanResult struct {
		apps []Application
		errs []string
	}
	results := make([]dockerScanResult, len(scanTargets))
	jobs := make(chan int)
	var wait sync.WaitGroup
	workers := dockerPackageWorkers
	if len(scanTargets) < workers {
		workers = len(scanTargets)
	}
	for worker := 0; worker < workers; worker++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for index := range jobs {
				container := scanTargets[index]
				if ctx.Err() != nil {
					continue
				}
				info, err := readDockerOSInfo(ctx, binary, container.id)
				if err != nil {
					continue
				}
				packages, packageErrs := readDockerContainerPackages(ctx, binary,
					container, info)
				scoped := scopeDockerPackageApps(container, info, packages)
				if len(packageErrs) > 0 && len(scoped) > 0 {
					packageErrs = nil
				}
				results[index] = dockerScanResult{apps: scoped, errs: packageErrs}
			}
		}()
	}
	for index := range scanTargets {
		jobs <- index
	}
	close(jobs)
	wait.Wait()
	for index := range results {
		apps = append(apps, results[index].apps...)
		for _, scanErr := range results[index].errs {
			if scanErr != "" {
				errs = append(errs, "Docker container "+scanTargets[index].name+": "+scanErr)
			}
		}
	}
	if ctx.Err() != nil {
		errs = append(errs, "Docker container package scan timed out or was cancelled")
	}
	return apps, errs
}

func collectDockerApplications() ([]Application, []string) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return readDockerApps(ctx)
}
