// Package live checks whether URLs still exist on the current site, so we can
// tell which archived URLs have been deleted. It is politely concurrent:
// bounded workers plus a request-rate cap, because we may probe thousands of
// URLs and shouldn't hammer the target (or look like an attack).
package live

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/manavdoshi-dev/ghostarchive/internal/model"
	"golang.org/x/sync/errgroup"
	"golang.org/x/time/rate"
)

// Checker probes live URLs.
type Checker struct {
	http    *http.Client
	limiter *rate.Limiter
	workers int
}

// New builds a checker. rps caps requests/second; workers caps concurrency.
func New(rps float64, workers int) *Checker {
	if rps <= 0 {
		rps = 10
	}
	if workers <= 0 {
		workers = 20
	}
	return &Checker{
		http: &http.Client{
			Timeout: 12 * time.Second,
			// Treat redirects as their own signal rather than following them.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		limiter: rate.NewLimiter(rate.Limit(rps), 1),
		workers: workers,
	}
}

// Check returns the live status of a single URL.
func (c *Checker) Check(ctx context.Context, url string) model.LiveStatus {
	if err := c.limiter.Wait(ctx); err != nil {
		return model.StatusError
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return model.StatusError
	}
	req.Header.Set("User-Agent", "ghostarchive")

	resp, err := c.http.Do(req)
	if err != nil {
		return model.StatusError
	}
	resp.Body.Close()
	return classify(resp.StatusCode)
}

// CheckAll probes every URL concurrently and returns a map url -> status.
func (c *Checker) CheckAll(ctx context.Context, urls []string) map[string]model.LiveStatus {
	results := make(map[string]model.LiveStatus, len(urls))
	var mu sync.Mutex

	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(c.workers)
	for _, u := range urls {
		u := u
		g.Go(func() error {
			status := c.Check(ctx, u)
			mu.Lock()
			results[u] = status
			mu.Unlock()
			return nil
		})
	}
	_ = g.Wait()
	return results
}

func classify(code int) model.LiveStatus {
	switch {
	case code >= 200 && code < 300:
		return model.StatusLive
	case code >= 300 && code < 400:
		return model.StatusRedirect
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return model.StatusBlocked
	case code == http.StatusNotFound || code == http.StatusGone:
		return model.StatusGone
	default:
		return model.StatusError
	}
}
