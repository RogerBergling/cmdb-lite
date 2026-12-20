package main

import (
	"strings"
)

type osvLanguageEcosystem struct {
	Source    string
	Ecosystem string
}

var osvLanguageEcosystems = map[string]osvLanguageEcosystem{
	"pypi":      {Source: "pypi", Ecosystem: "PyPI"},
	"npm":       {Source: "npm", Ecosystem: "npm"},
	"rubygems":  {Source: "rubygems", Ecosystem: "RubyGems"},
	"packagist": {Source: "packagist", Ecosystem: "Packagist"},
	"golang":    {Source: "golang", Ecosystem: "Go"},
	"cargo":     {Source: "cargo", Ecosystem: "crates.io"},
	"maven":     {Source: "maven", Ecosystem: "Maven"},
	"nuget":     {Source: "nuget", Ecosystem: "NuGet"},
}

func detectLanguageTarget(agent *cveAgent) *cveTarget {
	if agent == nil {
		return nil
	}
	source := ""
	for i := range agent.Apps {
		appSource := strings.ToLower(strings.TrimSpace(agent.Apps[i].Source))
		ecosystem, ok := osvLanguageEcosystems[appSource]
		if !ok {
			if appSource != "" {
				return nil
			}
			continue
		}
		if source != "" && source != ecosystem.Source {
			return nil
		}
		source = ecosystem.Source
	}
	if source == "" {
		return nil
	}
	ecosystem := osvLanguageEcosystems[source]
	return &cveTarget{
		SourceID: "osv:" + ecosystem.Source,
		Name:     ecosystem.Ecosystem + " OSV",
		Kind:     "osvlang",
		URL: "https://osv-vulnerabilities.storage.googleapis.com/" +
			ecosystem.Ecosystem + "/all.zip",
		Major: ecosystem.Ecosystem,
	}
}

func normalizeOSVPackageName(source, name string) string {
	name = strings.TrimSpace(name)
	source = strings.ToLower(strings.TrimSpace(source))
	switch source {
	case "pypi":
		lower := strings.ToLower(name)
		var builder strings.Builder
		lastDash := false
		for i := 0; i < len(lower); i++ {
			c := lower[i]
			if c == '-' || c == '_' || c == '.' {
				if builder.Len() > 0 && !lastDash {
					builder.WriteByte('-')
					lastDash = true
				}
				continue
			}
			builder.WriteByte(c)
			lastDash = false
		}
		return strings.Trim(builder.String(), "-")
	case "npm", "rubygems", "packagist", "nuget", "cargo":
		return strings.ToLower(name)
	default:
		return name
	}
}

func osvPackageKey(source, name string) string {
	return strings.ToLower(strings.TrimSpace(source)) + "\x00" +
		normalizeOSVPackageName(source, name)
}

func normalizeOSVPackageVersion(source, version string) string {
	version = strings.TrimSpace(version)
	source = strings.ToLower(strings.TrimSpace(source))
	switch source {
	case "pypi", "npm", "rubygems", "packagist", "golang", "cargo", "nuget":
		if len(version) > 1 && (version[0] == 'v' || version[0] == 'V') &&
			version[1] >= '0' && version[1] <= '9' {
			version = version[1:]
		}
	}
	return version
}

func osvSourceForEcosystem(ecosystem string) string {
	lower := strings.ToLower(strings.TrimSpace(ecosystem))
	switch {
	case lower == "pypi":
		return "pypi"
	case lower == "npm":
		return "npm"
	case lower == "rubygems":
		return "rubygems"
	case lower == "packagist":
		return "packagist"
	case lower == "go":
		return "golang"
	case lower == "crates.io" || lower == "cargo":
		return "cargo"
	case lower == "maven":
		return "maven"
	case lower == "nuget":
		return "nuget"
	case strings.HasPrefix(lower, "alpine"):
		return "apk"
	default:
		return "rpm"
	}
}

func isOSVSupportedSource(source string) bool {
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "rpm", "apk", "pypi", "npm", "rubygems", "packagist",
		"golang", "cargo", "maven", "nuget":
		return true
	default:
		return false
	}
}

func compareSemverVersion(a, b string) int {
	strip := func(value string) string {
		value = strings.TrimSpace(value)
		if len(value) > 1 && (value[0] == 'v' || value[0] == 'V') &&
			value[1] >= '0' && value[1] <= '9' {
			value = value[1:]
		}
		if index := strings.IndexByte(value, '+'); index >= 0 {
			value = value[:index]
		}
		return value
	}
	a = strip(a)
	b = strip(b)
	coreA, preA := a, ""
	coreB, preB := b, ""
	if index := strings.IndexByte(a, '-'); index >= 0 {
		coreA, preA = a[:index], a[index+1:]
	}
	if index := strings.IndexByte(b, '-'); index >= 0 {
		coreB, preB = b[:index], b[index+1:]
	}
	partsA := strings.Split(coreA, ".")
	partsB := strings.Split(coreB, ".")
	maxParts := len(partsA)
	if len(partsB) > maxParts {
		maxParts = len(partsB)
	}
	compareNumeric := func(left, right string) int {
		left = strings.TrimLeft(strings.TrimSpace(left), "0")
		right = strings.TrimLeft(strings.TrimSpace(right), "0")
		if left == "" {
			left = "0"
		}
		if right == "" {
			right = "0"
		}
		if len(left) != len(right) {
			if len(left) < len(right) {
				return -1
			}
			return 1
		}
		return strings.Compare(left, right)
	}
	for i := 0; i < maxParts; i++ {
		partA, partB := "0", "0"
		if i < len(partsA) {
			partA = partsA[i]
		}
		if i < len(partsB) {
			partB = partsB[i]
		}
		if isAllDigits(partA) && isAllDigits(partB) {
			if cmp := compareNumeric(partA, partB); cmp != 0 {
				return cmp
			}
			continue
		}
		if cmp := strings.Compare(partA, partB); cmp != 0 {
			return cmp
		}
	}
	if preA == "" && preB == "" {
		return 0
	}
	if preA == "" {
		return 1
	}
	if preB == "" {
		return -1
	}
	tokensA := strings.FieldsFunc(strings.ToLower(preA), func(r rune) bool {
		return r == '.' || r == '-' || r == '_'
	})
	tokensB := strings.FieldsFunc(strings.ToLower(preB), func(r rune) bool {
		return r == '.' || r == '-' || r == '_'
	})
	maxTokens := len(tokensA)
	if len(tokensB) > maxTokens {
		maxTokens = len(tokensB)
	}
	for i := 0; i < maxTokens; i++ {
		if i >= len(tokensA) {
			return -1
		}
		if i >= len(tokensB) {
			return 1
		}
		tokenA, tokenB := tokensA[i], tokensB[i]
		digitA, digitB := isAllDigits(tokenA), isAllDigits(tokenB)
		switch {
		case digitA && digitB:
			if cmp := compareNumeric(tokenA, tokenB); cmp != 0 {
				return cmp
			}
		case digitA && !digitB:
			return -1
		case !digitA && digitB:
			return 1
		default:
			if cmp := strings.Compare(tokenA, tokenB); cmp != 0 {
				return cmp
			}
		}
	}
	return 0
}

func isAllDigits(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

type versionToken struct {
	numeric bool
	value   string
}

func looseVersionTokens(version string) []versionToken {
	version = strings.ToLower(strings.TrimSpace(version))
	if len(version) > 1 && (version[0] == 'v' || version[0] == 'V') &&
		version[1] >= '0' && version[1] <= '9' {
		version = version[1:]
	}
	if index := strings.IndexByte(version, '+'); index >= 0 {
		version = version[:index]
	}
	var tokens []versionToken
	i := 0
	for i < len(version) {
		c := version[i]
		if c < '0' || c > '9' {
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
				start := i
				for i < len(version) &&
					((version[i] >= 'a' && version[i] <= 'z') ||
						(version[i] >= 'A' && version[i] <= 'Z')) {
					i++
				}
				tokens = append(tokens, versionToken{value: version[start:i]})
				continue
			}
			i++
			continue
		}
		start := i
		for i < len(version) && version[i] >= '0' && version[i] <= '9' {
			i++
		}
		value := strings.TrimLeft(version[start:i], "0")
		if value == "" {
			value = "0"
		}
		tokens = append(tokens, versionToken{numeric: true, value: value})
	}
	return tokens
}

func looseAlphaRank(value string) int {
	switch value {
	case "dev", "snapshot":
		return -5
	case "a", "alpha":
		return -4
	case "b", "beta":
		return -3
	case "pre", "preview", "milestone":
		return -2
	case "rc", "c":
		return -1
	case "post", "pl", "patch":
		return 1
	default:
		return 0
	}
}

func compareLooseVersion(a, b string) int {
	tokensA := looseVersionTokens(a)
	tokensB := looseVersionTokens(b)
	maxTokens := len(tokensA)
	if len(tokensB) > maxTokens {
		maxTokens = len(tokensB)
	}
	for i := 0; i < maxTokens; i++ {
		if i >= len(tokensA) {
			if !tokensB[i].numeric && looseAlphaRank(tokensB[i].value) < 0 {
				return 1
			}
			return -1
		}
		if i >= len(tokensB) {
			if !tokensA[i].numeric && looseAlphaRank(tokensA[i].value) < 0 {
				return -1
			}
			return 1
		}
		tokenA, tokenB := tokensA[i], tokensB[i]
		switch {
		case tokenA.numeric && tokenB.numeric:
			if len(tokenA.value) != len(tokenB.value) {
				if len(tokenA.value) < len(tokenB.value) {
					return -1
				}
				return 1
			}
			if cmp := strings.Compare(tokenA.value, tokenB.value); cmp != 0 {
				return cmp
			}
		case tokenA.numeric:
			return 1
		case tokenB.numeric:
			return -1
		default:
			rankA, rankB := looseAlphaRank(tokenA.value), looseAlphaRank(tokenB.value)
			if rankA != rankB {
				if rankA < rankB {
					return -1
				}
				return 1
			}
			if cmp := strings.Compare(tokenA.value, tokenB.value); cmp != 0 {
				return cmp
			}
		}
	}
	return 0
}
