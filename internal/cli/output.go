package cli

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/manavdoshi-dev/ghostarchive/internal/model"
	"github.com/spf13/cobra"
)

func renderHuman(cmd *cobra.Command, findings []model.Finding, archivedTotal int, deep bool) {
	out := cmd.OutOrStdout()

	if len(findings) == 0 {
		fmt.Fprintf(out, "\nscanned %d archived URLs — no interesting deletions found.\n", archivedTotal)
		return
	}

	fmt.Fprintf(out, "\n%d deleted-but-archived URL(s) of interest (from %d archived):\n", len(findings), archivedTotal)
	for _, f := range findings {
		fmt.Fprintf(out, "\n  [score %d] %s\n", f.Score, f.Archived.URL)
		fmt.Fprintf(out, "    why      : %s\n", strings.Join(f.Reasons, ", "))
		fmt.Fprintf(out, "    archived : %s (first seen %s, archive status %s)\n",
			f.WaybackURL, humanDate(f.Archived.FirstSeen), f.Archived.ArchivedCode)
		if len(f.Secrets) > 0 {
			for _, s := range f.Secrets {
				fmt.Fprintf(out, "    SECRET   : %s = %s\n", s.Rule, s.Redacted)
			}
		}
		if len(f.Endpoints) > 0 {
			shown := f.Endpoints
			extra := 0
			if len(shown) > 8 {
				extra = len(shown) - 8
				shown = shown[:8]
			}
			fmt.Fprintf(out, "    endpoints: %s", strings.Join(shown, ", "))
			if extra > 0 {
				fmt.Fprintf(out, " (+%d more)", extra)
			}
			fmt.Fprintln(out)
		}
	}

	fmt.Fprintf(out, "\n%d finding(s).", len(findings))
	if !deep {
		fmt.Fprint(out, " Re-run with --deep to pull archived copies and scan them for secrets/endpoints.")
	}
	fmt.Fprintln(out)
}

func renderJSON(cmd *cobra.Command, findings []model.Finding, archivedTotal int) error {
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		ArchivedTotal int             `json:"archived_total"`
		Findings      []model.Finding `json:"findings"`
	}{archivedTotal, findings})
}

// humanDate turns a CDX timestamp (YYYYMMDDhhmmss) into YYYY-MM-DD.
func humanDate(ts string) string {
	if len(ts) >= 8 {
		return ts[0:4] + "-" + ts[4:6] + "-" + ts[6:8]
	}
	return ts
}
