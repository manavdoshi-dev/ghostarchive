// Package cli is ghostarchive's command-line surface.
package cli

import (
	"context"
	"os"
	"os/signal"

	"github.com/spf13/cobra"
)

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "ghostarchive",
		Short: "Find what a site deleted — but the Internet Archive still remembers",
		Long: `ghostarchive lists every URL the Wayback Machine has recorded for a domain,
checks which ones are now gone from the live site, and surfaces the
interesting deletions — backup files, config, admin panels, API endpoints.
With --deep it pulls the archived copy of the juiciest dead URLs and scans
them for secrets and endpoints the live site no longer exposes.`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(newScanCmd())
	return root
}

// Execute runs ghostarchive with a signal-cancellable context.
func Execute() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return newRootCmd().ExecuteContext(ctx)
}
