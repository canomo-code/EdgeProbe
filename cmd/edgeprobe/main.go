package main

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/canomo-code/EdgeProbe/internal/connector"
	"github.com/canomo-code/EdgeProbe/internal/probe"
	"github.com/canomo-code/EdgeProbe/internal/report"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return runGUI(ctx, nil, stdout, stderr)
	}
	if args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(stdout, "Usage: edgeprobe [gui|edge|app|connector] [options]")
		fmt.Fprintln(stdout, "  gui        Open the local graphical interface (default)")
		fmt.Fprintln(stdout, "  edge       Compare TCP and HTTP protocol availability")
		fmt.Fprintln(stdout, "  app        Measure an HTTPS download or WSS echo service")
		fmt.Fprintln(stdout, "  connector  Import cloudflared transport diagnostics")
		fmt.Fprintln(stdout, "Run a command with --help for its options.")
		return 0
	}
	switch args[0] {
	case "gui":
		return runGUI(ctx, args[1:], stdout, stderr)
	case probe.Edge, probe.App:
		return runProbes(ctx, args[0], args[1:], stdout, stderr)
	case "connector":
		return runConnector(args[1:], stdout, stderr)
	default:
		fmt.Fprintln(stderr, "unknown command; run edgeprobe --help")
		return 2
	}
}

func runProbes(ctx context.Context, scenario string, args []string, stdout, stderr io.Writer) int {
	var config probe.Config
	config.Scenario = scenario
	flags := flag.NewFlagSet(scenario, flag.ContinueOnError)
	flags.SetOutput(stderr)
	target := flags.String("target", "", "URL of a service you control")
	candidateFile := flags.String("candidates", "", "file with one IP or IP:port per line")
	protocols := flags.String("protocols", "", "comma-separated protocols (tcp,h1,h2,h3,wss)")
	output := flags.String("output", "results", "directory for private local results")
	caFile := flags.String("ca-file", "", "additional trusted CA certificate in PEM format")
	share := flags.Bool("share-summary", false, "also write a CSV with candidate labels and aggregate metrics")
	rank := flags.String("rank", "", "sort by latency or throughput after availability")
	flags.BoolVar(&config.DNSControl, "dns-control", true, "measure the normal DNS address as a control")
	flags.IntVar(&config.Rounds, "rounds", 3, "attempts per target and protocol")
	parallel := 4
	if scenario == probe.App {
		parallel = 1
	}
	flags.IntVar(&config.Parallel, "parallel", parallel, "maximum concurrent attempts")
	flags.DurationVar(&config.Timeout, "timeout", 8*time.Second, "limit for a single attempt")
	flags.BoolVar(&config.Reuse, "reuse", false, "reuse HTTP connections between rounds")
	flags.StringVar(&config.Network, "network", "", "local label for the network or egress")
	flags.Int64Var(&config.Budget, "budget", 256*1024*1024, "maximum planned application payload bytes")
	if scenario == probe.App {
		flags.Int64Var(&config.BodyBytes, "bytes", 0, "exact number of bytes in the HTTPS response")
		flags.StringVar(&config.BodySHA256, "sha256", "", "expected SHA-256 of the HTTPS body")
		flags.IntVar(&config.Messages, "messages", 5, "binary messages per WSS echo session")
		flags.IntVar(&config.MessageSize, "message-bytes", 4096, "bytes in each WSS echo message")
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "unexpected positional arguments")
		return 2
	}

	var err error
	config.Target, err = probe.ParseTarget(*target, scenario)
	if err != nil {
		return invalid(stderr, err)
	}
	if *protocols == "" {
		*protocols = defaultProtocols(config.Target.Scheme, scenario)
	}
	config.Protocols, err = probe.ParseProtocols(*protocols)
	if err != nil {
		return invalid(stderr, err)
	}
	ranking := *rank
	if ranking == "" {
		ranking = "latency"
		if scenario == probe.App && config.Target.Scheme == "https" {
			ranking = "throughput"
		}
	}
	if ranking != "latency" && (ranking != "throughput" || scenario != probe.App) {
		return invalid(stderr, errors.New("rank must be latency or, for app, throughput"))
	}
	if config.BodySHA256 != "" {
		hash, err := hex.DecodeString(config.BodySHA256)
		if err != nil || len(hash) != 32 || config.Target.Scheme != "https" {
			return invalid(stderr, errors.New("sha256 requires a 64-digit hex digest and HTTPS target"))
		}
	}
	if *candidateFile != "" {
		file, err := os.Open(*candidateFile)
		if err != nil {
			return invalid(stderr, errors.New("could not open the candidate list"))
		}
		config.Candidates, err = probe.ReadCandidates(file, probe.TargetPort(config.Target))
		closeErr := file.Close()
		if err = errors.Join(err, closeErr); err != nil {
			return invalid(stderr, err)
		}
	}
	if *caFile != "" {
		config.Roots, err = withAdditionalCA(*caFile)
		if err != nil {
			return invalid(stderr, err)
		}
	}
	if err := config.Validate(); err != nil {
		return invalid(stderr, err)
	}

	results, err := report.Open(*output, scenario)
	if err != nil {
		fmt.Fprintf(stderr, "create results: %v\n", err)
		return 1
	}
	runErr := probe.Run(ctx, config, results.Add)
	saveErr := results.Finish(ranking, *share)
	ok, failed, canceled := results.Counts()
	fmt.Fprintf(stdout, "Results: %s\nSuccessful: %d, failed: %d, canceled: %d\n", results.Dir, ok, failed, canceled)
	if saveErr != nil {
		fmt.Fprintf(stderr, "write results: %v\n", saveErr)
		return 1
	}
	if errors.Is(runErr, context.Canceled) {
		return 130
	}
	if runErr != nil {
		fmt.Fprintf(stderr, "run: %v\n", runErr)
		return 1
	}
	if ok == 0 {
		return 1
	}
	return 0
}

func defaultProtocols(scheme, scenario string) string {
	switch {
	case scheme == "wss":
		return "wss"
	case scheme == "http":
		return "tcp,h1"
	case scenario == probe.Edge:
		return "tcp,h1,h2,h3"
	default:
		return "h1,h2,h3"
	}
}

func withAdditionalCA(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("could not read the CA file")
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		return nil, errors.New("could not load the system CA pool")
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("the CA file has no PEM certificate")
	}
	return pool, nil
}

func invalid(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, err)
	return 2
}

func runConnector(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("connector", flag.ContinueOnError)
	flags.SetOutput(stderr)
	prechecks := flags.String("prechecks", "", "cloudflared prechecks.json")
	logs := flags.String("logs", "", "cloudflared JSON-lines log")
	output := flags.String("output", "results", "directory for local results")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 || (*prechecks == "" && *logs == "") {
		return invalid(stderr, errors.New("provide --prechecks or --logs"))
	}
	dir, err := report.NewDirectory(*output, "connector")
	if err != nil {
		fmt.Fprintf(stderr, "create results: %v\n", err)
		return 1
	}
	outFile, err := os.OpenFile(filepath.Join(dir, "connector.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		fmt.Fprintf(stderr, "create connector results: %v\n", err)
		return 1
	}
	encoder := json.NewEncoder(outFile)
	count := 0
	emit := func(event connector.Event) error {
		if err := encoder.Encode(event); err != nil {
			return err
		}
		count++
		return nil
	}

	var imports []error
	for _, input := range []struct {
		path string
		read func(io.Reader, func(connector.Event) error) error
	}{
		{*prechecks, connector.ReadPrechecks},
		{*logs, connector.ReadRegistrations},
	} {
		if input.path == "" {
			continue
		}
		file, err := os.Open(input.path)
		if err != nil {
			imports = append(imports, err)
			continue
		}
		imports = append(imports, input.read(file, emit), file.Close())
	}
	imports = append(imports, outFile.Close())
	fmt.Fprintf(stdout, "Results: %s\nConnector records: %d\n", dir, count)
	if err := errors.Join(imports...); err != nil {
		fmt.Fprintf(stderr, "import diagnostics: %v\n", err)
		return 1
	}
	if count == 0 {
		fmt.Fprintln(stderr, "no QUIC or HTTP/2 diagnostic records found")
		return 1
	}
	return 0
}
