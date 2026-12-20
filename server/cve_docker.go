package main

import (
	"regexp"
	"strings"
)

var dockerVersionPattern = regexp.MustCompile(`(?i)^v?(\d+(?:\.\d+){0,4}(?:[a-z]\d*)?)`)

type dockerImageCandidate struct {
	Vendor  string
	Product string
}

// dockerImageCatalog maps common container image repositories to candidate
// NVD CPE vendor/product pairs. Images outside this curated catalog remain
// visible in agent inventory but do not create synthetic NVD matches.
var dockerImageCatalog = map[string][]dockerImageCandidate{
	"nginx":                     {{"f5", "nginx"}, {"nginx", "nginx"}},
	"httpd":                     {{"apache", "http_server"}},
	"tomcat":                    {{"apache", "tomcat"}},
	"postgres":                  {{"postgresql", "postgresql"}},
	"postgresql":                {{"postgresql", "postgresql"}},
	"mysql":                     {{"oracle", "mysql_server"}},
	"mariadb":                   {{"mariadb", "mariadb"}},
	"redis":                     {{"redis", "redis"}},
	"mongo":                     {{"mongodb", "mongodb"}},
	"mongodb":                   {{"mongodb", "mongodb"}},
	"memcached":                 {{"memcached", "memcached"}},
	"rabbitmq":                  {{"broadcom", "rabbitmq_server"}},
	"node":                      {{"nodejs", "node.js"}},
	"python":                    {{"python", "python"}},
	"golang":                    {{"golang", "go"}},
	"php":                       {{"php", "php"}},
	"wordpress":                 {{"wordpress", "wordpress"}},
	"nextcloud":                 {{"nextcloud", "nextcloud_server"}},
	"grafana/grafana":           {{"grafana", "grafana"}},
	"prom/prometheus":           {{"prometheus", "prometheus"}},
	"elasticsearch":             {{"elastic", "elasticsearch"}},
	"kibana":                    {{"elastic", "kibana"}},
	"logstash":                  {{"elastic", "logstash"}},
	"traefik":                   {{"traefik", "traefik"}},
	"caddy":                     {{"caddyserver", "caddy"}},
	"haproxy":                   {{"haproxy", "haproxy"}},
	"hashicorp/vault":           {{"hashicorp", "vault"}},
	"vault":                     {{"hashicorp", "vault"}},
	"hashicorp/consul":          {{"hashicorp", "consul"}},
	"consul":                    {{"hashicorp", "consul"}},
	"minio/minio":               {{"minio", "minio"}},
	"jenkins/jenkins":           {{"jenkins", "jenkins"}},
	"gitea/gitea":               {{"gitea", "gitea"}},
	"ghost":                     {{"ghost", "ghost"}},
	"influxdb":                  {{"influxdata", "influxdb"}},
	"quay.io/keycloak/keycloak": {{"redhat", "keycloak"}},
	"keycloak/keycloak":         {{"redhat", "keycloak"}},
	"sonarqube":                 {{"sonarsource", "sonarqube"}},
	"portainer/portainer-ce":    {{"portainer", "portainer"}},
	"portainer/portainer":       {{"portainer", "portainer"}},
	"pihole/pihole":             {{"pi-hole", "pi-hole"}},
	"matrixdotorg/synapse":      {{"matrix", "synapse"}},
	"vaultwarden/server":        {{"dani-garcia", "vaultwarden"}},
}

func normalizeDockerImageRepository(repo string) string {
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

func dockerImageVersion(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if match := dockerVersionPattern.FindStringSubmatch(raw); len(match) == 2 {
		return cveLimit(match[1], 255)
	}
	return ""
}

func dockerImageCandidates(repo string) []dockerImageCandidate {
	normalized := normalizeDockerImageRepository(repo)
	if normalized == "" {
		return nil
	}
	if candidates, ok := dockerImageCatalog[normalized]; ok {
		return candidates
	}
	return nil
}

func dockerAppMappings(agent cveAgent) []cveWindowsMapping {
	if agent.ID == "" {
		return nil
	}
	var result []cveWindowsMapping
	for i := range agent.Apps {
		app := &agent.Apps[i]
		if !strings.EqualFold(strings.TrimSpace(app.Source), "docker") {
			continue
		}
		if strings.TrimSpace(app.Key) == "" {
			continue
		}
		repo := normalizeDockerImageRepository(app.SourcePackage)
		if repo == "" {
			repo = normalizeDockerImageRepository(app.Name)
		}
		candidates := dockerImageCandidates(repo)
		if len(candidates) == 0 {
			continue
		}
		version := dockerImageVersion(app.SourceVersion)
		if version == "" {
			version = dockerImageVersion(app.Version)
		}
		if version == "" {
			continue
		}
		arch := windowsTargetHW(app.Architecture)
		if arch == "" {
			arch = windowsTargetHW(agent.Architecture)
		}
		for _, candidate := range candidates {
			result = append(result, cveWindowsMapping{
				SubjectKey:     "docker\x00" + agent.ID + "\x00" + app.Key,
				AgentID:        agent.ID,
				AppKey:         app.Key,
				PackageName:    app.Name,
				PackageVersion: version,
				SourcePackage:  repo,
				PackageSource:  "docker",
				Vendor:         candidate.Vendor,
				Product:        candidate.Product,
				Version:        version,
				TargetHW:       arch,
			})
		}
	}
	return result
}
