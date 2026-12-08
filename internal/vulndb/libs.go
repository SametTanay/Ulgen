package vulndb

import (
	"net/url"
	"regexp"
	"strings"
)

type libraryAlias struct {
	alias string
	npm   string
}

// knownLibraries is sorted by descending alias length so longer names (such as
// jquery-migrate, jquery-ui, react-dom, angular.js, angularjs) match first.
var knownLibraries = []libraryAlias{
	{alias: "jquery-migrate", npm: "jquery-migrate"},
	{alias: "angular.js", npm: "angular"},
	{alias: "handlebars", npm: "handlebars"},
	{alias: "underscore", npm: "underscore"},
	{alias: "angularjs", npm: "angular"},
	{alias: "bootstrap", npm: "bootstrap"},
	{alias: "dompurify", npm: "dompurify"},
	{alias: "jquery-ui", npm: "jquery-ui"},
	{alias: "react-dom", npm: "react-dom"},
	{alias: "backbone", npm: "backbone"},
	{alias: "knockout", npm: "knockout"},
	{alias: "angular", npm: "angular"},
	{alias: "jquery", npm: "jquery"},
	{alias: "lodash", npm: "lodash"},
	{alias: "moment", npm: "moment"},
	{alias: "axios", npm: "axios"},
	{alias: "react", npm: "react"},
	{alias: "vue", npm: "vue"},
}

var dotDigitsPattern = regexp.MustCompile(`\d+(?:\.\d+)+`)

// DetectLibrary extracts a known JavaScript npm package and version from a script src URL.
func DetectLibrary(src string) (Package, bool) {
	pathPart, queryPart := splitScriptURL(src)
	if pathPart == "" {
		return Package{}, false
	}

	lowerPath := strings.ToLower(pathPart)
	for _, entry := range knownLibraries {
		matches := findAliasMatches(lowerPath, entry.alias)
		if len(matches) == 0 {
			continue
		}

		version, ok := findLibraryVersion(lowerPath, queryPart, matches, len(entry.alias))
		if !ok {
			return Package{}, false
		}
		return Package{
			Ecosystem: "npm",
			Name:      entry.npm,
			Version:   version,
		}, true
	}

	return Package{}, false
}

func splitScriptURL(src string) (pathPart, queryPart string) {
	src = strings.TrimSpace(src)
	if src == "" {
		return "", ""
	}

	if parsed, err := url.Parse(src); err == nil {
		return parsed.Path, parsed.RawQuery
	}

	if hash := strings.IndexByte(src, '#'); hash >= 0 {
		src = src[:hash]
	}
	pathPart = src
	if q := strings.IndexByte(src, '?'); q >= 0 {
		pathPart = src[:q]
		queryPart = src[q+1:]
	}

	lower := strings.ToLower(pathPart)
	switch {
	case strings.HasPrefix(lower, "http://"):
		pathPart = stripAuthority(pathPart[len("http://"):])
	case strings.HasPrefix(lower, "https://"):
		pathPart = stripAuthority(pathPart[len("https://"):])
	case strings.HasPrefix(lower, "//"):
		pathPart = stripAuthority(pathPart[2:])
	}
	return pathPart, queryPart
}

func stripAuthority(rest string) string {
	idx := strings.IndexByte(rest, '/')
	if idx < 0 {
		return ""
	}
	return rest[idx:]
}

func findAliasMatches(lowerPath, alias string) []int {
	var indices []int
	offset := 0
	for offset <= len(lowerPath)-len(alias) {
		rel := strings.Index(lowerPath[offset:], alias)
		if rel < 0 {
			break
		}
		start := offset + rel
		end := start + len(alias)
		prevOK := start == 0 || !isAlphaNum(lowerPath[start-1])
		nextOK := end == len(lowerPath) || !isAlphaNum(lowerPath[end])
		if prevOK && nextOK {
			indices = append(indices, start)
		}
		offset = start + 1
	}
	return indices
}

func findLibraryVersion(lowerPath, queryPart string, matches []int, aliasLen int) (string, bool) {
	for _, start := range matches {
		if ver, ok := extractLeadingVersion(lowerPath[start+aliasLen:]); ok {
			return ver, true
		}
	}

	if ver, ok := extractVersion(lowerPath); ok {
		return ver, true
	}

	if queryPart != "" {
		if values, err := url.ParseQuery(queryPart); err == nil {
			for _, key := range []string{"ver", "version", "v"} {
				for _, val := range values[key] {
					if ver, ok := extractVersion(val); ok {
						return ver, true
					}
				}
			}
		}
		if ver, ok := extractVersion(queryPart); ok {
			return ver, true
		}
	}

	return "", false
}

func extractLeadingVersion(rest string) (string, bool) {
	if len(rest) < 4 {
		return "", false
	}
	switch rest[0] {
	case '-', '@', '/', '_', '.':
	default:
		return "", false
	}

	pos := 1
	if pos < len(rest) && (rest[pos] == 'v' || rest[pos] == 'V') {
		pos++
	}
	if pos >= len(rest) || !isDigit(rest[pos]) {
		return "", false
	}

	loc := dotDigitsPattern.FindStringIndex(rest[pos:])
	if loc == nil || loc[0] != 0 {
		return "", false
	}

	candidate := rest[pos : pos+loc[1]]
	dots := strings.Count(candidate, ".")
	if dots != 1 && dots != 2 {
		return "", false
	}

	end := pos + loc[1]
	if end < len(rest) && isAlphaNum(rest[end]) {
		return "", false
	}
	return candidate, true
}

func extractVersion(s string) (string, bool) {
	matches := dotDigitsPattern.FindAllStringIndex(s, -1)
	for _, loc := range matches {
		start, end := loc[0], loc[1]
		candidate := s[start:end]
		dots := strings.Count(candidate, ".")
		if dots != 1 && dots != 2 {
			continue
		}
		if !validVersionPrefix(s, start) {
			continue
		}
		if end < len(s) && isAlphaNum(s[end]) {
			continue
		}
		return candidate, true
	}
	return "", false
}

func validVersionPrefix(s string, start int) bool {
	if start == 0 {
		return true
	}
	prev := s[start-1]
	if prev == 'v' || prev == 'V' {
		return start-1 == 0 || !isAlphaNum(s[start-2])
	}
	return !isAlphaNum(prev)
}

func isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || isDigit(b)
}
