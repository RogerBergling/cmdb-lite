package main

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

func parseDpkgStatus(file io.Reader) ([]Application, []string) {
	var apps []Application
	var errs []string
	fields := make(map[string]string)
	malformed := 0
	flush := func() {
		if len(fields) == 0 {
			return
		}
		status := fields["Status"]
		statusFields := strings.Fields(status)
		installed := len(statusFields) >= 3 && statusFields[len(statusFields)-1] == "installed"
		if installed {
			name := strings.TrimSpace(fields["Package"])
			arch := strings.TrimSpace(fields["Architecture"])
			appVersion := strings.TrimSpace(fields["Version"])
			if name != "" && arch != "" && appVersion != "" {
				sizeKB := int64(0)
				if value := strings.TrimSpace(fields["Installed-Size"]); value != "" {
					if parsed, parseErr := strconv.ParseInt(value, 10, 64); parseErr == nil && parsed > 0 {
						sizeKB = parsed
					}
				}
				sourcePackage := name
				sourceVersion := appVersion
				if sourceField := strings.TrimSpace(fields["Source"]); sourceField != "" {
					if index := strings.Index(sourceField, " ("); index > 0 {
						sourcePackage = strings.TrimSpace(sourceField[:index])
						versionText := strings.TrimSpace(sourceField[index+2:])
						if strings.HasSuffix(versionText, ")") {
							versionText = strings.TrimSpace(versionText[:len(versionText)-1])
						}
						if versionText != "" {
							sourceVersion = versionText
						}
					} else {
						sourcePackage = sourceField
					}
				}
				apps = append(apps, Application{
					Key:           "deb:" + name + ":" + arch,
					Name:          name,
					Version:       appVersion,
					Publisher:     strings.TrimSpace(fields["Maintainer"]),
					Source:        "deb",
					SourcePackage: sourcePackage,
					SourceVersion: sourceVersion,
					Architecture:  arch,
					SizeKB:        sizeKB,
				})
			} else {
				malformed++
			}
		}
		fields = make(map[string]string)
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		key, value, found := strings.Cut(line, ":")
		if !found {
			malformed++
			continue
		}
		fields[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	if err := scanner.Err(); err != nil {
		errs = append(errs, "cannot parse dpkg status: "+err.Error())
	}
	flush()
	if malformed > 0 {
		errs = append(errs, fmt.Sprintf("ignored %d malformed dpkg status entries", malformed))
	}
	if len(apps) == 0 && len(errs) == 0 {
		errs = append(errs, "dpkg status contained no installed packages")
	}
	return apps, errs
}

func parseRPMOutput(output string) ([]Application, []string) {
	var apps []Application
	var errs []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		fields := strings.SplitN(line, "\t", 8)
		if len(fields) < 8 {
			errs = append(errs, "ignored malformed rpm record")
			continue
		}
		name := strings.TrimSpace(fields[0])
		arch := strings.TrimSpace(fields[4])
		if name == "" || arch == "" {
			continue
		}
		versionText := strings.TrimSpace(fields[2])
		if release := strings.TrimSpace(fields[3]); release != "" {
			versionText += "-" + release
		}
		if epoch := strings.TrimSpace(fields[1]); epoch != "" && epoch != "0" && epoch != "(none)" {
			versionText = epoch + ":" + versionText
		}
		installDate := ""
		if seconds, parseErr := strconv.ParseInt(strings.TrimSpace(fields[6]), 10, 64); parseErr == nil && seconds > 0 {
			installDate = time.Unix(seconds, 0).UTC().Format("2006-01-02")
		}
		sizeKB := int64(0)
		if size, parseErr := strconv.ParseInt(strings.TrimSpace(fields[7]), 10, 64); parseErr == nil && size > 0 {
			sizeKB = size / 1024
		}
		apps = append(apps, Application{
			Key:          "rpm:" + name + ":" + arch,
			Name:         name,
			Version:      versionText,
			Publisher:    strings.TrimSpace(fields[5]),
			Source:       "rpm",
			Architecture: arch,
			InstallDate:  installDate,
			SizeKB:       sizeKB,
		})
	}
	return apps, errs
}
