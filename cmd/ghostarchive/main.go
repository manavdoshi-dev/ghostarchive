package main

import (
	"fmt"
	"os"

	"github.com/manavdoshi-dev/ghostarchive/internal/cli"
)

func main() {
	if err := cli.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "ghostarchive:", err)
		os.Exit(1)
	}
}
