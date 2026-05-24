// Package model holds the core types for ghostarchive.
package model

// LiveStatus classifies what happened when we requested a URL on the live site.
type LiveStatus string

const (
	StatusLive    LiveStatus = "live"     // 2xx
	StatusRedirect LiveStatus = "redirect" // 3xx
	StatusGone    LiveStatus = "gone"     // 404 / 410
	StatusError   LiveStatus = "error"    // DNS/conn/timeout
	StatusBlocked LiveStatus = "blocked"  // 401/403
)

// ArchivedURL is one URL the Wayback Machine has a record of.
type ArchivedURL struct {
	URL         string `json:"url"`
	FirstSeen   string `json:"first_seen"`    // earliest snapshot timestamp (YYYYMMDDhhmmss)
	LastSeen    string `json:"last_seen"`     // latest snapshot timestamp
	ArchivedCode string `json:"archived_code"` // HTTP status recorded by the archive
	MimeType    string `json:"mimetype"`
	Snapshots   int    `json:"snapshots"`
}

// SecretHit is a credential-like string recovered from archived content.
type SecretHit struct {
	Rule    string `json:"rule"`
	Redacted string `json:"redacted"`
}

// Finding is a URL the archive remembers that is no longer live, ranked by how
// interesting it is, optionally enriched with what we recovered from the
// archived copy.
type Finding struct {
	Archived  ArchivedURL `json:"archived"`
	Live      LiveStatus  `json:"live_status"`
	Score     int         `json:"score"`     // interest score
	Reasons   []string    `json:"reasons"`   // why it scored (e.g. ".env file", "admin path")
	WaybackURL string     `json:"wayback_url,omitempty"` // direct link to the archived copy
	Secrets   []SecretHit `json:"secrets,omitempty"`     // recovered from archived content
	Endpoints []string    `json:"endpoints,omitempty"`   // URLs/paths found in archived JS/JSON
}
