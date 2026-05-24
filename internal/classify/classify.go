// Package classify scores how "interesting" a URL is from a security point of
// view — backup files, config, secrets, admin/internal paths — so the report
// surfaces the URLs worth pulling from the archive first.
package classify

import (
	"net/url"
	"path"
	"strings"
)

// Result is an interest score plus the human reasons behind it.
type Result struct {
	Score   int
	Reasons []string
}

// sensitive file extensions and the weight/label they carry.
var extSignals = map[string]string{
	".env": "env file", ".sql": "database dump", ".bak": "backup file",
	".old": "backup file", ".backup": "backup file", ".swp": "editor swap file",
	".zip": "archive", ".tar": "archive", ".gz": "archive", ".tgz": "archive",
	".pem": "private key", ".key": "private key", ".p12": "keystore",
	".config": "config file", ".conf": "config file", ".ini": "config file",
	".yml": "config file", ".yaml": "config file", ".log": "log file",
}

// path/filename substrings that suggest sensitive functionality.
var pathSignals = map[string]string{
	"admin": "admin path", "login": "auth path", "internal": "internal path",
	"staging": "non-prod path", "/dev/": "non-prod path", "debug": "debug path",
	"backup": "backup path", "private": "private path", "secret": "secret path",
	"config": "config path", "wp-config": "wordpress config", ".git/": "exposed git",
	"phpinfo": "phpinfo", "server-status": "apache status", "actuator": "spring actuator",
	"graphql": "graphql endpoint", "/api/": "api path", "credentials": "credentials",
	"id_rsa": "ssh key", ".aws": "aws config", "dump": "data dump",
}

// Score returns the interest score and reasons for a URL.
func Score(rawurl string) Result {
	u, err := url.Parse(rawurl)
	lowerPath := strings.ToLower(rawurl)
	if err == nil {
		lowerPath = strings.ToLower(u.Path)
	}

	var res Result
	seen := map[string]bool{}
	add := func(points int, reason string) {
		if seen[reason] {
			return
		}
		seen[reason] = true
		res.Score += points
		res.Reasons = append(res.Reasons, reason)
	}

	ext := strings.ToLower(path.Ext(lowerPath))
	if label, ok := extSignals[ext]; ok {
		add(5, label)
	}
	// .json/.xml are interesting only with a corroborating path signal (too
	// common on their own), handled below as a mild signal.
	if ext == ".json" || ext == ".xml" {
		add(1, "structured data")
	}

	for sub, label := range pathSignals {
		if strings.Contains(lowerPath, sub) {
			add(3, label)
		}
	}
	return res
}
