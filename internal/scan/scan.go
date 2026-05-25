// Package scan inspects archived content recovered from the Wayback Machine
// for two things worth surfacing: secrets (credentials) and endpoints (URLs
// and API paths) that may no longer appear anywhere on the live site.
package scan

import (
	"regexp"
	"sort"
	"strings"

	"github.com/manavdoshi-dev/ghostarchive/internal/model"
)

type secretRule struct {
	name string
	re   *regexp.Regexp
}

var secretRules = []secretRule{
	{"aws-access-key", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"github-pat", regexp.MustCompile(`\bghp_[0-9A-Za-z]{36}\b`)},
	{"slack-token", regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)},
	{"google-api-key", regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`)},
	{"stripe-secret", regexp.MustCompile(`\bsk_live_[0-9a-zA-Z]{24,}\b`)},
	{"private-key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)},
	{"generic-secret", regexp.MustCompile(`(?i)(?:api[_-]?key|secret|token|password)["']?\s*[:=]\s*["']?([A-Za-z0-9/+=_\-]{16,})`)},
}

// endpoint patterns: absolute URLs and root-relative API-ish paths.
var (
	absURLRe = regexp.MustCompile(`https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,}`)
	apiPathRe = regexp.MustCompile(`["'\(](/(?:api|v\d|graphql|admin|internal|rest)/[A-Za-z0-9._/\-]{2,})`)
)

// Content scans archived bytes and returns recovered secrets and endpoints.
func Content(body []byte) (secrets []model.SecretHit, endpoints []string) {
	text := string(body)

	secSeen := map[string]bool{}
	for _, r := range secretRules {
		for _, m := range r.re.FindAllStringSubmatch(text, -1) {
			val := m[0]
			if len(m) > 1 && m[1] != "" {
				val = m[1]
			}
			key := r.name + "|" + val
			if secSeen[key] {
				continue
			}
			secSeen[key] = true
			secrets = append(secrets, model.SecretHit{Rule: r.name, Redacted: redact(val)})
		}
	}

	epSeen := map[string]bool{}
	addEP := func(s string) {
		s = strings.Trim(s, `"'()`)
		if s == "" || epSeen[s] {
			return
		}
		epSeen[s] = true
		endpoints = append(endpoints, s)
	}
	for _, m := range absURLRe.FindAllString(text, -1) {
		addEP(m)
	}
	for _, m := range apiPathRe.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			addEP(m[1])
		}
	}
	sort.Strings(endpoints)
	return secrets, endpoints
}

func redact(s string) string {
	r := []rune(s)
	if len(r) <= 8 {
		return "********"
	}
	return string(r[:4]) + "…" + string(r[len(r)-4:])
}
