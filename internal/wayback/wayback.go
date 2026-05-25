// Package wayback talks to the Internet Archive's Wayback Machine: it lists
// every URL the archive has ever recorded for a domain (via the CDX API) and
// fetches the raw archived content of any snapshot.
package wayback

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/manavdoshi-dev/ghostarchive/internal/model"
)

const (
	cdxEndpoint    = "https://web.archive.org/cdx/search/cdx"
	snapshotBase   = "https://web.archive.org/web"
	maxSnapshotBody = 2 << 20 // 2 MiB of archived content is plenty to scan
)

// Client is a Wayback Machine client.
type Client struct {
	http *http.Client
}

// New builds a client. The timeout is deliberately generous: the CDX endpoint
// can take a long time to enumerate heavily-archived domains.
func New() *Client {
	return &Client{http: &http.Client{Timeout: 120 * time.Second}}
}

// ListURLs returns the unique URLs the archive has seen under domain (and its
// subdomains), capped at limit (0 = no cap). Each URL collapses to its first
// recorded snapshot.
func (c *Client) ListURLs(ctx context.Context, domain string, limit int) ([]model.ArchivedURL, error) {
	q := url.Values{}
	q.Set("url", domain)
	q.Set("matchType", "domain") // include subdomains + all paths
	q.Set("output", "json")
	q.Set("fl", "original,timestamp,statuscode,mimetype")
	q.Set("collapse", "urlkey") // one row per unique URL
	// Only URLs the archive actually captured with real content (HTTP 2xx).
	// A snapshot that merely recorded a 404 has nothing to recover.
	q.Set("filter", "statuscode:2..")
	if limit > 0 {
		q.Set("limit", fmt.Sprint(limit))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cdxEndpoint+"?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ghostarchive")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cdx request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cdx: status %d", resp.StatusCode)
	}

	// CDX json is a [][]string where row 0 is the header.
	var rows [][]string
	if err := json.NewDecoder(resp.Body).Decode(&rows); err != nil {
		return nil, fmt.Errorf("cdx decode: %w", err)
	}
	if len(rows) < 2 {
		return nil, nil
	}
	col := columnIndex(rows[0])

	out := make([]model.ArchivedURL, 0, len(rows)-1)
	for _, r := range rows[1:] {
		get := func(name string) string {
			if i, ok := col[name]; ok && i < len(r) {
				return r[i]
			}
			return ""
		}
		out = append(out, model.ArchivedURL{
			URL:          get("original"),
			FirstSeen:    get("timestamp"),
			LastSeen:     get("timestamp"),
			ArchivedCode: get("statuscode"),
			MimeType:     get("mimetype"),
			Snapshots:    1,
		})
	}
	return out, nil
}

// SnapshotURL returns a human-facing link to the archived copy.
func SnapshotURL(timestamp, original string) string {
	return fmt.Sprintf("%s/%s/%s", snapshotBase, timestamp, original)
}

// rawSnapshotURL returns the "id_" variant, which serves the original archived
// bytes without the Wayback toolbar/rewriting — what we want for scanning.
func rawSnapshotURL(timestamp, original string) string {
	return fmt.Sprintf("%s/%sid_/%s", snapshotBase, timestamp, original)
}

// FetchSnapshot downloads the raw archived content of a URL at a timestamp.
func (c *Client) FetchSnapshot(ctx context.Context, timestamp, original string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawSnapshotURL(timestamp, original), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ghostarchive")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("snapshot: status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxSnapshotBody))
}

func columnIndex(header []string) map[string]int {
	m := make(map[string]int, len(header))
	for i, name := range header {
		m[name] = i
	}
	return m
}
