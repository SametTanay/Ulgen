// Package waf recognises block pages of web application firewalls and
// intrusion detection systems.
package waf

import "strings"

// markers are strings that block pages of common WAFs, CDNs and IDS contain.
var markers = []string{
	"web application firewall", "request blocked", "hacking attempt detected", "attack detected",
	"your request was blocked", "request rejected", "mod_security", "modsecurity", "cloudflare ray id",
	"incapsula incident", "akamai reference", "sucuri website firewall", "attention required!",
}

// Blocked reports whether a response looks like a WAF or IDS block page.
// Some IDS (PHPIDS, for one) answer with 200, so short pages count as well.
func Blocked(status int, body string) bool {
	body = strings.ToLower(body)
	if status != 403 && status != 406 && status != 501 && status < 500 && len(body) > 2048 {
		return false
	}
	for _, marker := range markers {
		if strings.Contains(body, marker) {
			return true
		}
	}
	return false
}
