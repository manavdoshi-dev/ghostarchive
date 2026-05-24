package cli

import (
	"context"
	"fmt"
	"io"
	"sort"

	"github.com/manavdoshi-dev/ghostarchive/internal/classify"
	"github.com/manavdoshi-dev/ghostarchive/internal/live"
	"github.com/manavdoshi-dev/ghostarchive/internal/model"
	"github.com/manavdoshi-dev/ghostarchive/internal/scan"
	"github.com/manavdoshi-dev/ghostarchive/internal/wayback"
	"github.com/spf13/cobra"
)

func newScanCmd() *cobra.Command {
	var (
		limit    int
		rps      float64
		workers  int
		minScore int
		deep     bool
		top      int
		asJSON   bool
	)
	cmd := &cobra.Command{
		Use:   "scan <domain>",
		Short: "Scan a domain's archived URLs for interesting deletions",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			domain := args[0]
			ctx := cmd.Context()
			errOut := cmd.ErrOrStderr()

			wb := wayback.New()
			fmt.Fprintf(errOut, "querying Wayback Machine for %s ...\n", domain)
			archived, err := wb.ListURLs(ctx, domain, limit)
			if err != nil {
				return err
			}
			fmt.Fprintf(errOut, "archive knows %d unique URLs\n", len(archived))

			// Score first so we only liveness-check the URLs worth reporting —
			// fewer requests, politer to the target.
			type cand struct {
				a model.ArchivedURL
				c classify.Result
			}
			var candidates []cand
			for _, a := range archived {
				c := classify.Score(a.URL)
				if c.Score >= minScore {
					candidates = append(candidates, cand{a, c})
				}
			}
			fmt.Fprintf(errOut, "%d candidates scored >= %d; checking which are now gone ...\n", len(candidates), minScore)

			urls := make([]string, len(candidates))
			for i, c := range candidates {
				urls[i] = c.a.URL
			}
			status := live.New(rps, workers).CheckAll(ctx, urls)

			var findings []model.Finding
			for _, c := range candidates {
				if status[c.a.URL] != model.StatusGone {
					continue
				}
				findings = append(findings, model.Finding{
					Archived:   c.a,
					Live:       model.StatusGone,
					Score:      c.c.Score,
					Reasons:    c.c.Reasons,
					WaybackURL: wayback.SnapshotURL(c.a.FirstSeen, c.a.URL),
				})
			}
			sort.SliceStable(findings, func(i, j int) bool {
				return findings[i].Score > findings[j].Score
			})

			if deep {
				deepScan(ctx, wb, findings, top, errOut)
			}

			if asJSON {
				return renderJSON(cmd, findings, len(archived))
			}
			renderHuman(cmd, findings, len(archived), deep)
			return nil
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 5000, "max archived URLs to pull from the CDX API (0 = no cap)")
	cmd.Flags().Float64Var(&rps, "rps", 10, "live-site requests per second (be polite)")
	cmd.Flags().IntVar(&workers, "workers", 20, "concurrent liveness-check workers")
	cmd.Flags().IntVar(&minScore, "min-score", 1, "only report deleted URLs with at least this interest score")
	cmd.Flags().BoolVar(&deep, "deep", false, "fetch the archived copy of top findings and scan for secrets/endpoints")
	cmd.Flags().IntVar(&top, "top", 25, "with --deep, how many top findings to fetch+scan")
	cmd.Flags().BoolVar(&asJSON, "json", false, "emit findings as JSON")
	return cmd
}

// deepScan pulls archived content for the top findings and enriches them.
func deepScan(ctx context.Context, wb *wayback.Client, findings []model.Finding, top int, errOut io.Writer) {
	n := top
	if n > len(findings) {
		n = len(findings)
	}
	fmt.Fprintf(errOut, "deep-scanning archived copies of top %d findings ...\n", n)
	for i := 0; i < n; i++ {
		body, err := wb.FetchSnapshot(ctx, findings[i].Archived.FirstSeen, findings[i].Archived.URL)
		if err != nil {
			continue
		}
		secrets, endpoints := scan.Content(body)
		findings[i].Secrets = secrets
		findings[i].Endpoints = endpoints
	}
}
