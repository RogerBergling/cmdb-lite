package main

import (
	"encoding/json"
	"strings"
)

const dockerPackageInstallPrefix = "docker-pkg:"

type dockerPackageMeta struct {
	Container    string `json:"container"`
	Image        string `json:"image"`
	OSID         string `json:"os_id"`
	OSName       string `json:"os_name"`
	OSVersion    string `json:"os_version"`
	Codename     string `json:"codename"`
	Architecture string `json:"arch"`
}

func normalizeDockerPackageApp(app *cveApp) (dockerPackageMeta, cveApp, bool) {
	if app == nil || !strings.HasPrefix(app.InstallLocation, dockerPackageInstallPrefix) {
		return dockerPackageMeta{}, cveApp{}, false
	}
	var meta dockerPackageMeta
	if err := json.Unmarshal([]byte(strings.TrimPrefix(app.InstallLocation,
		dockerPackageInstallPrefix)), &meta); err != nil {
		return dockerPackageMeta{}, cveApp{}, false
	}
	meta.Container = strings.TrimSpace(meta.Container)
	meta.Image = strings.TrimSpace(meta.Image)
	meta.OSID = strings.ToLower(strings.TrimSpace(meta.OSID))
	meta.OSName = strings.TrimSpace(meta.OSName)
	meta.OSVersion = strings.TrimSpace(meta.OSVersion)
	meta.Codename = strings.TrimSpace(meta.Codename)
	meta.Architecture = strings.TrimSpace(meta.Architecture)
	if meta.Container == "" {
		return dockerPackageMeta{}, cveApp{}, false
	}
	source := strings.ToLower(strings.TrimSpace(app.Source))
	packageSource := ""
	switch source {
	case "docker-deb":
		packageSource = "deb"
	case "docker-rpm":
		packageSource = "rpm"
	case "docker-apk":
		packageSource = "apk"
	default:
		return dockerPackageMeta{}, cveApp{}, false
	}
	normalized := *app
	normalized.Source = packageSource
	return meta, normalized, true
}

func containerAgentsFor(agent cveAgent) []cveAgent {
	var result []cveAgent
	index := make(map[string]int)
	for i := range agent.Apps {
		app := &agent.Apps[i]
		meta, normalized, ok := normalizeDockerPackageApp(app)
		if !ok {
			continue
		}
		key := meta.Container + "\x00" + meta.Image + "\x00" + meta.OSID + "\x00" +
			meta.OSName + "\x00" + meta.OSVersion + "\x00" + meta.Architecture
		position, exists := index[key]
		if !exists {
			osName := meta.OSName
			if osName == "" {
				osName = strings.TrimSpace(meta.OSID + " " + meta.OSVersion)
			}
			if osName == "" {
				continue
			}
			arch := meta.Architecture
			if arch == "" {
				arch = agent.Architecture
			}
			containerAgent := cveAgent{
				ID:            agent.ID,
				DisplayName:   agent.DisplayName,
				Hostname:      agent.Hostname,
				Status:        agent.Status,
				OSFamily:      "linux",
				OSName:        osName,
				OSVersion:     meta.OSVersion,
				Architecture:  arch,
				KernelVersion: "",
			}
			result = append(result, containerAgent)
			position = len(result) - 1
			index[key] = position
		}
		result[position].Apps = append(result[position].Apps, normalized)
	}
	return result
}
