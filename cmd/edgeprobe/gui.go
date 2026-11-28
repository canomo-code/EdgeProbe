package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/canomo-code/EdgeProbe/internal/gui"
)

func runGUI(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("gui", flag.ContinueOnError)
	flags.SetOutput(stderr)
	output := flags.String("output", "", "directory for local GUI results (default: per-user EdgeProbe directory)")
	noBrowser := flags.Bool("no-browser", false, "print the local URL without opening a browser")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		return invalid(stderr, errors.New("unexpected positional arguments"))
	}
	if err := gui.Serve(ctx, *output, !*noBrowser, stdout, stderr); err != nil {
		fmt.Fprintf(stderr, "open EdgeProbe: %v\n", err)
		return 1
	}
	return 0
}
