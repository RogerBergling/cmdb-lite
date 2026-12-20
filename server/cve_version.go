package main

import (
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

func cveLimit(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 0 {
		return ""
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.TrimSpace(s[:cut])
}

func isDebianDigit(c byte) bool { return c >= '0' && c <= '9' }

func debianOrder(c byte) int {
	switch {
	case c == '~':
		return -1
	case c >= 'A' && c <= 'Z':
		return int(c)
	case c >= 'a' && c <= 'z':
		return int(c)
	default:
		return int(c) + 256
	}
}

func debianVerRevCmp(a, b string) int {
	ia, ib := 0, 0
	for ia < len(a) || ib < len(b) {
		for (ia < len(a) && !isDebianDigit(a[ia])) ||
			(ib < len(b) && !isDebianDigit(b[ib])) {
			ac, bc := 0, 0
			if ia < len(a) && !isDebianDigit(a[ia]) {
				ac = debianOrder(a[ia])
			}
			if ib < len(b) && !isDebianDigit(b[ib]) {
				bc = debianOrder(b[ib])
			}
			if ac != bc {
				if ac < bc {
					return -1
				}
				return 1
			}
			if ia < len(a) && !isDebianDigit(a[ia]) {
				ia++
			}
			if ib < len(b) && !isDebianDigit(b[ib]) {
				ib++
			}
		}
		for ia < len(a) && a[ia] == '0' {
			ia++
		}
		for ib < len(b) && b[ib] == '0' {
			ib++
		}
		firstDiff := 0
		for ia < len(a) && isDebianDigit(a[ia]) &&
			ib < len(b) && isDebianDigit(b[ib]) {
			if firstDiff == 0 {
				firstDiff = int(a[ia]) - int(b[ib])
			}
			ia++
			ib++
		}
		if ia < len(a) && isDebianDigit(a[ia]) {
			return 1
		}
		if ib < len(b) && isDebianDigit(b[ib]) {
			return -1
		}
		if firstDiff != 0 {
			if firstDiff < 0 {
				return -1
			}
			return 1
		}
	}
	return 0
}

func splitEpochVersion(version string) (int64, string) {
	index := strings.IndexByte(version, ':')
	if index <= 0 {
		return 0, version
	}
	for i := 0; i < index; i++ {
		if version[i] < '0' || version[i] > '9' {
			return 0, version
		}
	}
	epoch, err := strconv.ParseInt(version[:index], 10, 64)
	if err != nil {
		return 0, version
	}
	return epoch, version[index+1:]
}

func compareEpoch(a, b int64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func compareDebianVersion(a, b string) int {
	epochA, restA := splitEpochVersion(a)
	epochB, restB := splitEpochVersion(b)
	if cmp := compareEpoch(epochA, epochB); cmp != 0 {
		return cmp
	}
	upstreamA, revisionA := restA, ""
	upstreamB, revisionB := restB, ""
	if index := strings.LastIndexByte(restA, '-'); index >= 0 {
		upstreamA, revisionA = restA[:index], restA[index+1:]
	}
	if index := strings.LastIndexByte(restB, '-'); index >= 0 {
		upstreamB, revisionB = restB[:index], restB[index+1:]
	}
	if cmp := debianVerRevCmp(upstreamA, upstreamB); cmp != 0 {
		return cmp
	}
	return debianVerRevCmp(revisionA, revisionB)
}

func isRPMAlphaNum(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z')
}

func isRPMAlpha(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func rpmVerCmp(a, b string) int {
	if a == b {
		return 0
	}
	ia, ib := 0, 0
	for ia < len(a) || ib < len(b) {
		for ia < len(a) && !isRPMAlphaNum(a[ia]) && a[ia] != '~' && a[ia] != '^' {
			ia++
		}
		for ib < len(b) && !isRPMAlphaNum(b[ib]) && b[ib] != '~' && b[ib] != '^' {
			ib++
		}
		aTilde := ia < len(a) && a[ia] == '~'
		bTilde := ib < len(b) && b[ib] == '~'
		if aTilde || bTilde {
			if aTilde && !bTilde {
				return -1
			}
			if !aTilde && bTilde {
				return 1
			}
			ia++
			ib++
			continue
		}
		aCaret := ia < len(a) && a[ia] == '^'
		bCaret := ib < len(b) && b[ib] == '^'
		if aCaret || bCaret {
			if ia >= len(a) {
				return -1
			}
			if ib >= len(b) {
				return 1
			}
			if !aCaret {
				return -1
			}
			if !bCaret {
				return 1
			}
			ia++
			ib++
			continue
		}
		if ia >= len(a) || ib >= len(b) {
			break
		}
		aDigit := a[ia] >= '0' && a[ia] <= '9'
		bDigit := b[ib] >= '0' && b[ib] <= '9'
		if aDigit != bDigit {
			if aDigit {
				return 1
			}
			return -1
		}
		if aDigit {
			for ia < len(a) && a[ia] == '0' {
				ia++
			}
			for ib < len(b) && b[ib] == '0' {
				ib++
			}
			startA, startB := ia, ib
			for ia < len(a) && a[ia] >= '0' && a[ia] <= '9' {
				ia++
			}
			for ib < len(b) && b[ib] >= '0' && b[ib] <= '9' {
				ib++
			}
			if ia-startA != ib-startB {
				if ia-startA > ib-startB {
					return 1
				}
				return -1
			}
			if cmp := strings.Compare(a[startA:ia], b[startB:ib]); cmp != 0 {
				return cmp
			}
		} else {
			startA, startB := ia, ib
			for ia < len(a) && isRPMAlpha(a[ia]) {
				ia++
			}
			for ib < len(b) && isRPMAlpha(b[ib]) {
				ib++
			}
			if cmp := strings.Compare(a[startA:ia], b[startB:ib]); cmp != 0 {
				return cmp
			}
		}
	}
	if ia >= len(a) && ib >= len(b) {
		return 0
	}
	if ia >= len(a) {
		return -1
	}
	return 1
}

func splitRPMVersion(version string) (string, string) {
	index := strings.IndexByte(version, '-')
	if index < 0 {
		return version, ""
	}
	return version[:index], version[index+1:]
}

func compareRPMVersion(a, b string) int {
	epochA, restA := splitEpochVersion(a)
	epochB, restB := splitEpochVersion(b)
	if cmp := compareEpoch(epochA, epochB); cmp != 0 {
		return cmp
	}
	versionA, releaseA := splitRPMVersion(restA)
	versionB, releaseB := splitRPMVersion(restB)
	if cmp := rpmVerCmp(versionA, versionB); cmp != 0 {
		return cmp
	}
	return rpmVerCmp(releaseA, releaseB)
}

func splitAPKRevision(version string) (string, string) {
	index := strings.LastIndex(version, "-r")
	if index < 0 || index+2 >= len(version) {
		return version, ""
	}
	return version[:index], version[index+2:]
}

func splitAPKSuffix(version string) (string, string) {
	if index := strings.IndexByte(version, '_'); index >= 0 {
		return version[:index], version[index+1:]
	}
	return version, ""
}

func apkSuffixRank(suffix string) (int, int) {
	suffix = strings.ToLower(strings.TrimSpace(suffix))
	name := suffix
	digits := ""
	for i := len(suffix) - 1; i >= 0; i-- {
		if suffix[i] >= '0' && suffix[i] <= '9' {
			digits = suffix[i:]
		} else {
			break
		}
	}
	if digits != "" {
		name = suffix[:len(suffix)-len(digits)]
	}
	rank := 0
	switch name {
	case "":
		rank = 0
	case "alpha":
		rank = -4
	case "beta":
		rank = -3
	case "pre":
		rank = -2
	case "rc":
		rank = -1
	case "cvs":
		rank = 1
	case "svn":
		rank = 2
	case "git":
		rank = 3
	case "hg":
		rank = 4
	case "p":
		rank = 5
	default:
		rank = 0
	}
	number := 0
	if digits != "" {
		if parsed, err := strconv.Atoi(digits); err == nil {
			number = parsed
		}
	}
	return rank, number
}

func compareAPKVersion(a, b string) int {
	baseA, revisionA := splitAPKRevision(a)
	baseB, revisionB := splitAPKRevision(b)
	coreA, suffixA := splitAPKSuffix(baseA)
	coreB, suffixB := splitAPKSuffix(baseB)
	if cmp := rpmVerCmp(coreA, coreB); cmp != 0 {
		return cmp
	}
	rankA, numA := apkSuffixRank(suffixA)
	rankB, numB := apkSuffixRank(suffixB)
	if rankA != rankB {
		if rankA < rankB {
			return -1
		}
		return 1
	}
	if numA != numB {
		if numA < numB {
			return -1
		}
		return 1
	}
	if cmp := rpmVerCmp("r"+revisionA, "r"+revisionB); cmp != 0 {
		return cmp
	}
	return 0
}

func compareOSVPackageVersion(packageSource, a, b string) int {
	source := strings.ToLower(strings.TrimSpace(packageSource))
	a = normalizeOSVPackageVersion(source, a)
	b = normalizeOSVPackageVersion(source, b)
	switch source {
	case "apk":
		return compareAPKVersion(a, b)
	case "npm", "golang", "cargo", "nuget", "packagist":
		return compareSemverVersion(a, b)
	case "pypi", "rubygems", "maven":
		return compareLooseVersion(a, b)
	default:
		return compareRPMVersion(a, b)
	}
}

func cveSeverityFromScore(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	case score > 0:
		return "low"
	default:
		return "unknown"
	}
}

func cvssSeverityFromScore(score float64) string {
	return cveSeverityFromScore(score)
}

func compareCPEVersion(a, b string) int {
	a = strings.ToLower(strings.TrimSpace(a))
	b = strings.ToLower(strings.TrimSpace(b))
	if a == b {
		return 0
	}
	return rpmVerCmp(a, b)
}

func normalizeSeverity(value string, score float64) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical", "urgent":
		return "critical"
	case "high", "important":
		return "high"
	case "medium", "moderate":
		return "medium"
	case "low", "negligible", "unimportant":
		return "low"
	}
	if score > 0 {
		return cveSeverityFromScore(score)
	}
	return "unknown"
}

func cvssV3Score(vector string) float64 {
	parts := strings.Split(strings.TrimSpace(vector), "/")
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "CVSS:3") {
		return 0
	}
	metrics := make(map[string]string, len(parts)-1)
	for _, part := range parts[1:] {
		key, value, ok := strings.Cut(part, ":")
		if ok {
			metrics[key] = value
		}
	}
	if metrics["AV"] == "" || metrics["AC"] == "" || metrics["PR"] == "" ||
		metrics["UI"] == "" || metrics["C"] == "" || metrics["I"] == "" ||
		metrics["A"] == "" {
		return 0
	}
	avWeight := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[metrics["AV"]]
	acWeight := map[string]float64{"L": 0.77, "H": 0.44}[metrics["AC"]]
	uiWeight := map[string]float64{"N": 0.85, "R": 0.62}[metrics["UI"]]
	scope := metrics["S"]
	if avWeight == 0 || acWeight == 0 || uiWeight == 0 ||
		(scope != "U" && scope != "C") {
		return 0
	}
	prTable := map[string]map[string]float64{
		"U": {"N": 0.85, "L": 0.62, "H": 0.27},
		"C": {"N": 0.85, "L": 0.68, "H": 0.5},
	}
	prWeight := prTable[scope][metrics["PR"]]
	if prWeight == 0 {
		return 0
	}
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0.0}
	cWeight, iWeight, aWeight := cia[metrics["C"]], cia[metrics["I"]], cia[metrics["A"]]
	if cWeight == 0 && iWeight == 0 && aWeight == 0 {
		return 0
	}
	if (metrics["C"] != "" && metrics["C"] != "N" && cWeight == 0) ||
		(metrics["I"] != "" && metrics["I"] != "N" && iWeight == 0) ||
		(metrics["A"] != "" && metrics["A"] != "N" && aWeight == 0) {
		return 0
	}
	impactSub := 1 - ((1 - cWeight) * (1 - iWeight) * (1 - aWeight))
	var impact float64
	if scope == "C" {
		impact = 7.52*(impactSub-0.029) - 3.25*math.Pow(impactSub-0.02, 15)
	} else {
		impact = 6.42 * impactSub
	}
	if impact <= 0 {
		return 0
	}
	exploit := 8.22 * avWeight * acWeight * prWeight * uiWeight
	score := impact + exploit
	if scope == "C" {
		score = 1.08 * score
	}
	if score > 10 {
		score = 10
	}
	return math.Ceil(score*10) / 10
}

func cveTrustedURL(value string) bool {
	value = strings.TrimSpace(value)
	return strings.HasPrefix(value, "https://") || strings.HasPrefix(value, "http://")
}
