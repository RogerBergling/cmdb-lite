package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const cveWindowsPackageSource = "windows"

// cveWindowsMapping is one candidate NVD CPE vendor/product for a Windows
// agent's operating system or installed application. An application can have
// more than one candidate when NVD has used historical vendor names (for
// example 7-Zip and Git).
type cveWindowsMapping struct {
	SubjectKey     string
	AgentID        string
	AppKey         string
	PackageName    string
	PackageVersion string
	SourcePackage  string
	PackageSource  string
	Vendor         string
	Product        string
	Version        string
	TargetHW       string
	IsOS           bool
}

type windowsAppCandidate struct {
	Vendor  string
	Product string
}

var (
	windowsBuildInText  = regexp.MustCompile(`(?i)\bbuild\s+(\d+)(?:\.(\d+))?`)
	windowsKernelVer    = regexp.MustCompile(`\b(\d+)\.(\d+)\.(\d+)\b`)
	windowsFullVersion  = regexp.MustCompile(`\b(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?\b`)
	windowsLeadingBuild = regexp.MustCompile(`^\s*(\d{4,6})(?:\.(\d+))?\b`)
	windowsRawVersion   = regexp.MustCompile(`(?i)\bv?(\d+(?:\.\d+){1,4}(?:[a-z]\d*)?)`)
	windowsExactVersion = regexp.MustCompile(`^\s*[vV]?\s*(\d+(?:\.\d+){1,4}(?:[a-z]\d*)?)`)

	windowsFirefoxVersion = regexp.MustCompile(`(?i)\bfirefox\s+v?(\d+(?:\.\d+){1,3})`)
	windowsPythonVersion  = regexp.MustCompile(`(?i)\bpython\s+(\d+\.\d+(?:\.\d+)?)`)
	windows7ZipVersion    = regexp.MustCompile(`(?i)\b7-zip\s+(\d+(?:\.\d+)+)`)
	windowsWinRARVersion  = regexp.MustCompile(`(?i)\bwinrar\s+(\d+(?:\.\d+)+)`)
	windowsNotepadVersion = regexp.MustCompile(`(?i)\bnotepad\+\+\s+v?(\d+(?:\.\d+)+)`)
	windowsPuTTYVersion   = regexp.MustCompile(`(?i)\bputty(?:\s+release)?\s+(\d+(?:\.\d+)+)`)
	windowsVLCVersion     = regexp.MustCompile(`(?i)\bvlc media player\s+(\d+(?:\.\d+)+)`)
	windowsWiresharkVer   = regexp.MustCompile(`(?i)\bwireshark\s+(\d+(?:\.\d+)+)`)
	windowsWinSCPVersion  = regexp.MustCompile(`(?i)\bwinscp\s+(\d+(?:\.\d+)+)`)
	windowsNodeVersion    = regexp.MustCompile(`(?i)\bnode\.js\s+v?(\d+\.\d+\.\d+)`)
	windowsGitVersion     = regexp.MustCompile(`(?i)\bgit(?:\s+version)?\s+(\d+\.\d+\.\d+)`)
	windowsLibreOfficeVer = regexp.MustCompile(`(?i)\blibreoffice\s+(\d+(?:\.\d+)+)`)
	windowsTeamViewerVer  = regexp.MustCompile(`(?i)\bteamviewer\s+(\d+(?:\.\d+)+)`)
	windowsAnyDeskVersion = regexp.MustCompile(`(?i)\banydesk\s+(\d+(?:\.\d+)+)`)
	windowsSQLServerName  = regexp.MustCompile(`(?i)\bsql server\s+(2016|2017|2019|2022)\b`)
	windowsApacheVersion  = regexp.MustCompile(`(?i)\bapache(?:\s+http server)?\s+(\d+\.\d+(?:\.\d+)?)`)
	windowsPostgreSQLVer  = regexp.MustCompile(`(?i)\bpostgresql\s+(\d+(?:\.\d+)?)`)
	windowsMySQLVersion   = regexp.MustCompile(`(?i)\bmysql server\s+(\d+(?:\.\d+)+)`)
)

func isWindowsAgent(agent cveAgent) bool {
	if strings.EqualFold(strings.TrimSpace(agent.OSFamily), cveWindowsPackageSource) {
		return true
	}
	return strings.Contains(strings.ToLower(agent.OSName), "windows")
}

func windowsTargetHW(architecture string) string {
	switch strings.ToLower(strings.TrimSpace(architecture)) {
	case "x86_64", "amd64", "x64":
		return "x64"
	case "x86", "i386", "i686", "386":
		return "x86"
	case "aarch64", "arm64":
		return "arm64"
	default:
		return ""
	}
}

func windowsNormalizeVersion(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if match := windowsExactVersion.FindStringSubmatch(raw); len(match) == 2 {
		return cveLimit(match[1], 255)
	}
	if match := windowsRawVersion.FindStringSubmatch(raw); len(match) == 2 {
		return cveLimit(match[1], 255)
	}
	return cveLimit(raw, 255)
}

func parseWindowsOSVersion(agent *cveAgent) (string, int, bool) {
	major, minor, build, ubr := 0, 0, 0, -1
	if match := windowsKernelVer.FindStringSubmatch(
		strings.TrimSpace(agent.KernelVersion)); len(match) == 4 {
		major, _ = strconv.Atoi(match[1])
		minor, _ = strconv.Atoi(match[2])
		build, _ = strconv.Atoi(match[3])
	}
	if match := windowsBuildInText.FindStringSubmatch(
		strings.TrimSpace(agent.OSVersion)); len(match) >= 2 {
		build, _ = strconv.Atoi(match[1])
		if len(match) >= 3 && match[2] != "" {
			ubr, _ = strconv.Atoi(match[2])
		}
	} else if match := windowsLeadingBuild.FindStringSubmatch(
		strings.TrimSpace(agent.OSVersion)); len(match) >= 2 {
		build, _ = strconv.Atoi(match[1])
		if len(match) >= 3 && match[2] != "" {
			ubr, _ = strconv.Atoi(match[2])
		}
	} else if match := windowsFullVersion.FindStringSubmatch(
		strings.TrimSpace(agent.OSVersion)); len(match) >= 4 {
		major, _ = strconv.Atoi(match[1])
		minor, _ = strconv.Atoi(match[2])
		build, _ = strconv.Atoi(match[3])
		if len(match) >= 5 && match[4] != "" {
			ubr, _ = strconv.Atoi(match[4])
		}
	}
	if build == 0 {
		return "", 0, false
	}
	if major == 0 {
		major, minor = 10, 0
	}
	version := fmt.Sprintf("%d.%d.%d", major, minor, build)
	if ubr >= 0 {
		version += "." + strconv.Itoa(ubr)
	}
	return version, build, true
}

func windowsOSProduct(osName string, build int) string {
	name := strings.ToLower(strings.TrimSpace(osName))
	if strings.Contains(name, "server") {
		switch {
		case build >= 26100 && build < 30000:
			return "windows_server_2025"
		case build >= 25398 && build < 26100:
			return "windows_server_2022_23h2"
		case build >= 20348 && build < 25398:
			return "windows_server_2022"
		case build == 17763:
			return "windows_server_2019"
		case build == 14393:
			return "windows_server_2016"
		}
		switch {
		case strings.Contains(name, "2025"):
			return "windows_server_2025"
		case strings.Contains(name, "2022"):
			return "windows_server_2022"
		case strings.Contains(name, "2019"):
			return "windows_server_2019"
		case strings.Contains(name, "2016"):
			return "windows_server_2016"
		}
		return ""
	}
	switch {
	case build >= 26200 && build < 30000:
		return "windows_11_25h2"
	case build >= 26100 && build < 26200:
		return "windows_11_24h2"
	case build >= 22631 && build < 26100:
		return "windows_11_23h2"
	case build >= 22621 && build < 22631:
		return "windows_11_22h2"
	case build >= 22000 && build < 22621:
		return "windows_11_21h2"
	case build == 19045:
		return "windows_10_22h2"
	case build == 19044:
		return "windows_10_21h2"
	case build == 19043:
		return "windows_10_21h1"
	case build == 19042:
		return "windows_10_20h2"
	case build == 19041:
		return "windows_10_2004"
	case build == 18363:
		return "windows_10_1909"
	case build == 18362:
		return "windows_10_1903"
	case build == 17763:
		return "windows_10_1809"
	case build == 17134:
		return "windows_10_1803"
	case build == 16299:
		return "windows_10_1709"
	case build == 15063:
		return "windows_10_1703"
	case build == 14393:
		return "windows_10_1607"
	case build == 10586:
		return "windows_10_1511"
	case build == 10240:
		return "windows_10_1507"
	default:
		return ""
	}
}

func windowsOSMapping(agent cveAgent) (cveWindowsMapping, bool) {
	if agent.ID == "" || !isWindowsAgent(agent) {
		return cveWindowsMapping{}, false
	}
	version, build, ok := parseWindowsOSVersion(&agent)
	if !ok {
		return cveWindowsMapping{}, false
	}
	product := windowsOSProduct(agent.OSName, build)
	if product == "" {
		return cveWindowsMapping{}, false
	}
	displayName := strings.TrimSpace(agent.OSName)
	if displayName == "" {
		displayName = "Windows"
	}
	return cveWindowsMapping{
		SubjectKey:     "os\x00" + agent.ID + "\x00" + product,
		AgentID:        agent.ID,
		AppKey:         "winos:" + product,
		PackageName:    cveLimit(displayName, 255),
		PackageVersion: cveLimit(version, 255),
		SourcePackage:  "microsoft/" + product,
		Vendor:         "microsoft",
		Product:        product,
		Version:        version,
		TargetHW:       windowsTargetHW(agent.Architecture),
		PackageSource:  cveWindowsPackageSource,
		IsOS:           true,
	}, true
}

func windowsAppVersion(rawVersion string, name string, pattern *regexp.Regexp,
	preferName bool) string {
	nameVersion := ""
	if pattern != nil {
		if match := pattern.FindStringSubmatch(name); len(match) == 2 {
			nameVersion = strings.TrimSpace(match[1])
		}
	}
	if preferName && nameVersion != "" {
		return cveLimit(nameVersion, 255)
	}
	if version := windowsNormalizeVersion(rawVersion); version != "" {
		return version
	}
	return cveLimit(nameVersion, 255)
}

func windowsAppCandidates(app *cveApp) ([]windowsAppCandidate, string) {
	name := strings.ToLower(cleanSingleLine(app.Name))
	publisher := strings.ToLower(cleanSingleLine(app.Publisher))
	if name == "" {
		return nil, ""
	}
	version := func(pattern *regexp.Regexp, preferName bool) string {
		return windowsAppVersion(app.Version, app.Name, pattern, preferName)
	}
	switch {
	case strings.Contains(name, "google chrome") &&
		!strings.Contains(name, "remote desktop") &&
		!strings.Contains(name, "cleanup"):
		return []windowsAppCandidate{{"google", "chrome"}}, version(nil, false)
	case strings.Contains(name, "mozilla firefox") || name == "firefox" ||
		strings.HasPrefix(name, "firefox "):
		if strings.Contains(name, "focus") {
			return nil, ""
		}
		return []windowsAppCandidate{{"mozilla", "firefox"}},
			version(windowsFirefoxVersion, false)
	case strings.Contains(name, "thunderbird"):
		return []windowsAppCandidate{{"mozilla", "thunderbird"}},
			version(nil, false)
	case strings.Contains(name, "microsoft edge") &&
		!strings.Contains(name, "webview") &&
		!strings.Contains(name, "update"):
		return []windowsAppCandidate{{"microsoft", "edge_chromium"}},
			version(nil, false)
	case strings.HasPrefix(name, "7-zip"):
		return []windowsAppCandidate{
			{"7-zip", "7-zip"},
			{"igor_pavlov", "7-zip"},
		}, version(windows7ZipVersion, false)
	case strings.HasPrefix(name, "winrar"):
		return []windowsAppCandidate{{"rarlab", "winrar"}},
			version(windowsWinRARVersion, false)
	case strings.HasPrefix(name, "notepad++"):
		return []windowsAppCandidate{{"notepad++", "notepad++"}},
			version(windowsNotepadVersion, false)
	case strings.HasPrefix(name, "putty"):
		return []windowsAppCandidate{{"putty", "putty"}},
			version(windowsPuTTYVersion, false)
	case strings.HasPrefix(name, "vlc media player"):
		return []windowsAppCandidate{{"videolan", "vlc_media_player"}},
			version(windowsVLCVersion, false)
	case strings.HasPrefix(name, "wireshark"):
		return []windowsAppCandidate{{"wireshark", "wireshark"}},
			version(windowsWiresharkVer, false)
	case strings.HasPrefix(name, "winscp"):
		return []windowsAppCandidate{{"winscp", "winscp"}},
			version(windowsWinSCPVersion, false)
	case strings.HasPrefix(name, "python ") ||
		strings.Contains(publisher, "python software foundation"):
		if strings.Contains(name, "launcher") {
			return nil, ""
		}
		return []windowsAppCandidate{{"python", "python"}},
			version(windowsPythonVersion, true)
	case strings.HasPrefix(name, "node.js"):
		return []windowsAppCandidate{{"nodejs", "node.js"}},
			version(windowsNodeVersion, false)
	case name == "git" || strings.HasPrefix(name, "git version") ||
		strings.Contains(publisher, "git development") ||
		strings.Contains(publisher, "git for windows"):
		return []windowsAppCandidate{
			{"git-scm", "git"},
			{"git", "git"},
		}, version(windowsGitVersion, false)
	case strings.Contains(name, "libreoffice"):
		return []windowsAppCandidate{{"libreoffice", "libreoffice"}},
			version(windowsLibreOfficeVer, false)
	case strings.Contains(name, "adobe acrobat reader dc"):
		return []windowsAppCandidate{{"adobe", "acrobat_reader_dc"}},
			version(nil, false)
	case strings.Contains(name, "adobe acrobat reader"):
		return []windowsAppCandidate{{"adobe", "acrobat_reader"}},
			version(nil, false)
	case strings.HasPrefix(name, "teamviewer"):
		return []windowsAppCandidate{{"teamviewer", "teamviewer"}},
			version(windowsTeamViewerVer, false)
	case strings.HasPrefix(name, "anydesk"):
		return []windowsAppCandidate{{"anydesk", "anydesk"}},
			version(windowsAnyDeskVersion, false)
	case strings.Contains(name, "microsoft sql server") &&
		!strings.Contains(name, "management studio") &&
		!strings.Contains(name, "reporting services") &&
		!strings.Contains(name, "integration services"):
		if match := windowsSQLServerName.FindStringSubmatch(app.Name); len(match) == 2 {
			return []windowsAppCandidate{{"microsoft", "sql_server_" + match[1]}},
				version(nil, false)
		}
		return nil, ""
	case strings.Contains(name, "microsoft visual studio code") ||
		name == "visual studio code":
		return []windowsAppCandidate{{"microsoft", "visual_studio_code"}},
			version(nil, false)
	case strings.Contains(name, "apache http server"):
		return []windowsAppCandidate{{"apache", "http_server"}},
			version(windowsApacheVersion, false)
	case strings.HasPrefix(name, "postgresql"):
		return []windowsAppCandidate{{"postgresql", "postgresql"}},
			version(windowsPostgreSQLVer, false)
	case strings.HasPrefix(name, "mysql server"):
		return []windowsAppCandidate{{"oracle", "mysql_server"}},
			version(windowsMySQLVersion, false)
	case strings.Contains(name, "zoom workplace") || name == "zoom" ||
		strings.HasPrefix(name, "zoom "):
		if strings.Contains(name, "installer") || strings.Contains(name, "outlook") {
			return nil, ""
		}
		return []windowsAppCandidate{{"zoom", "zoom"}},
			version(nil, false)
	default:
		return nil, ""
	}
}

func windowsAppMappings(agent cveAgent) []cveWindowsMapping {
	if agent.ID == "" || !isWindowsAgent(agent) {
		return nil
	}
	var result []cveWindowsMapping
	for i := range agent.Apps {
		app := &agent.Apps[i]
		if !strings.EqualFold(strings.TrimSpace(app.Source), cveWindowsPackageSource) {
			continue
		}
		if strings.TrimSpace(app.Key) == "" || strings.TrimSpace(app.Name) == "" {
			continue
		}
		candidates, version := windowsAppCandidates(app)
		if len(candidates) == 0 || version == "" {
			continue
		}
		arch := windowsTargetHW(app.Architecture)
		if arch == "" {
			arch = windowsTargetHW(agent.Architecture)
		}
		for _, candidate := range candidates {
			result = append(result, cveWindowsMapping{
				SubjectKey:     "app\x00" + agent.ID + "\x00" + app.Key,
				AgentID:        agent.ID,
				AppKey:         app.Key,
				PackageName:    cveLimit(app.Name, 255),
				PackageVersion: cveLimit(version, 255),
				SourcePackage:  candidate.Vendor + "/" + candidate.Product,
				Vendor:         candidate.Vendor,
				Product:        candidate.Product,
				Version:        cveLimit(version, 255),
				TargetHW:       arch,
				PackageSource:  cveWindowsPackageSource,
			})
		}
	}
	return result
}

func linuxDesktopAppMappings(agent cveAgent) []cveWindowsMapping {
	if isWindowsAgent(agent) || agent.ID == "" {
		return nil
	}
	var result []cveWindowsMapping
	for i := range agent.Apps {
		app := &agent.Apps[i]
		source := strings.ToLower(strings.TrimSpace(app.Source))
		if source != "flatpak" && source != "snap" {
			continue
		}
		if strings.TrimSpace(app.Key) == "" || strings.TrimSpace(app.Name) == "" {
			continue
		}
		candidates, version := windowsAppCandidates(app)
		if len(candidates) == 0 || version == "" {
			continue
		}
		arch := windowsTargetHW(app.Architecture)
		if arch == "" {
			arch = windowsTargetHW(agent.Architecture)
		}
		for _, candidate := range candidates {
			result = append(result, cveWindowsMapping{
				SubjectKey:     source + "\x00" + agent.ID + "\x00" + app.Key,
				AgentID:        agent.ID,
				AppKey:         app.Key,
				PackageName:    cveLimit(app.Name, 255),
				PackageVersion: cveLimit(version, 255),
				SourcePackage:  candidate.Vendor + "/" + candidate.Product,
				PackageSource:  source,
				Vendor:         candidate.Vendor,
				Product:        candidate.Product,
				Version:        cveLimit(version, 255),
				TargetHW:       arch,
			})
		}
	}
	return result
}

func buildWindowsMappings(agents []cveAgent) []cveWindowsMapping {
	var result []cveWindowsMapping
	for i := range agents {
		agent := agents[i]
		result = append(result, dockerAppMappings(agent)...)
		if !isWindowsAgent(agent) {
			result = append(result, linuxDesktopAppMappings(agent)...)
			continue
		}
		if mapping, ok := windowsOSMapping(agent); ok {
			result = append(result, mapping)
		}
		result = append(result, windowsAppMappings(agent)...)
	}
	sort.Slice(result, func(i, j int) bool {
		a, b := &result[i], &result[j]
		if a.AgentID != b.AgentID {
			return a.AgentID < b.AgentID
		}
		if a.AppKey != b.AppKey {
			return a.AppKey < b.AppKey
		}
		if a.Vendor != b.Vendor {
			return a.Vendor < b.Vendor
		}
		if a.Product != b.Product {
			return a.Product < b.Product
		}
		return a.Version < b.Version
	})
	return result
}

func nvdMappingFingerprint(ciMappings []cveProductMapping,
	windowsMappings []cveWindowsMapping) string {
	lines := make([]string, 0, len(ciMappings)+len(windowsMappings))
	for i := range ciMappings {
		m := &ciMappings[i]
		lines = append(lines, "ci\x00"+m.CIID+"\x00"+m.Vendor+"\x00"+
			m.Product+"\x00"+m.Version)
	}
	for i := range windowsMappings {
		m := &windowsMappings[i]
		lines = append(lines, "win\x00"+m.SubjectKey+"\x00"+m.AgentID+"\x00"+
			m.AppKey+"\x00"+m.PackageName+"\x00"+m.PackageVersion+"\x00"+
			m.SourcePackage+"\x00"+m.Vendor+"\x00"+m.Product+"\x00"+
			m.Version+"\x00"+m.TargetHW)
	}
	sort.Strings(lines)
	hash := sha256.New()
	_, _ = io.WriteString(hash, "nvd-matcher-v2\n")
	for _, line := range lines {
		_, _ = io.WriteString(hash, line)
		_, _ = io.WriteString(hash, "\n")
	}
	return hex.EncodeToString(hash.Sum(nil))
}
