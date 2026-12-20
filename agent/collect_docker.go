package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var dockerTagVersionPattern = regexp.MustCompile(`(?i)^v?(\d+(?:\.\d+){0,4}(?:[a-z]\d*)?)`)

type dockerPSRecord struct {
	ID      string `json:"ID"`
	Names   string `json:"Names"`
	Image   string `json:"Image"`
	ImageID string `json:"ImageID"`
	Labels  string `json:"Labels"`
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

func parseDockerPSOutput(output string) ([]Application, []string) {
	var apps []Application
	var errs []string
	malformed := 0
	arch := normalizedArchitecture(runtime.GOARCH)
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
		displayName := cleanText(repo+" ("+containerName+")", 511)
		imageRef := cleanText(record.Image, 255)
		installLocation := cleanText("container "+containerName+" \u00b7 "+imageRef, 1023)
		apps = append(apps, Application{
			Key:             cleanText("docker:"+containerName, 255),
			Name:            displayName,
			Version:         cleanText(version, 255),
			Publisher:       publisher,
			Source:          "docker",
			SourcePackage:   cleanText(repo, 255),
			SourceVersion:   cleanText(sourceVersion, 255),
			Architecture:    arch,
			InstallLocation: installLocation,
		})
	}
	if malformed > 0 {
		errs = append(errs, "ignored "+strconv.Itoa(malformed)+" malformed Docker container entries")
	}
	return apps, errs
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
	return parseDockerPSOutput(string(output))
}

func collectDockerApplications() ([]Application, []string) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return readDockerApps(ctx)
}
