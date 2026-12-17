package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/mcp"
	"github.com/wow220809/evproof/pkg/snapshotfs"
	"github.com/wow220809/evproof/pkg/verifier"
	"github.com/wow220809/evproof/policies"
)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var (
		ledgerPath    string
		hmacKeyEnv    string
		catalogFlag   string
		loadDomain    bool
		policyFiles   multiFlag
		snapshotRoot  string
		snapshotPlane string
		snapshotID    string
	)

	fs := flag.NewFlagSet("evproof-mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&ledgerPath, "ledger", "", "optional path to existing evidence ledger JSONL file (read-only preload; session snapshot atoms remain in memory)")
	fs.StringVar(&hmacKeyEnv, "hmac-env", "", "optional env var name holding session HMAC key (fails closed if unset/empty)")
	fs.StringVar(&catalogFlag, "catalog", "default", "capability catalog: 'default' (embedded), 'none', or path to JSON file")
	fs.BoolVar(&loadDomain, "domain-cloudsec", true, "load embedded domain-cloudsec policy pack")
	fs.Var(&policyFiles, "policy", "path to additional policy pack JSON file (repeatable)")
	fs.StringVar(&snapshotRoot, "snapshot-root", "", "optional read-only mounted root directory enabling snapshot evaluator and disk_list_dir/disk_glob/disk_stat/disk_grep/disk_pkg_info/disk_pe_meta/disk_read_range MCP tools")
	fs.StringVar(&snapshotPlane, "snapshot-plane", string(ir.PlaneHostPersisted), "evidence plane for --snapshot-root (host_persisted, container_merged, or valid sub-plane)")
	fs.StringVar(&snapshotID, "snapshot-id", "", "optional logical target_id for --snapshot-root (defaults to directory basename)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "fail-closed: unexpected positional arguments: %v\n", fs.Args())
		return 2
	}

	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})

	trimmedRoot := strings.TrimSpace(snapshotRoot)
	if visited["snapshot-root"] && trimmedRoot == "" {
		fmt.Fprintln(stderr, "fail-closed: --snapshot-root was provided but is empty")
		return 1
	}
	if trimmedRoot == "" && (visited["snapshot-plane"] || visited["snapshot-id"]) {
		fmt.Fprintln(stderr, "fail-closed: --snapshot-plane and --snapshot-id require a non-empty --snapshot-root")
		return 1
	}

	var hmacKey []byte
	if hmacKeyEnv != "" {
		val, ok := os.LookupEnv(hmacKeyEnv)
		if !ok || val == "" {
			fmt.Fprintf(stderr, "fail-closed: --hmac-env %q is unset or empty\n", hmacKeyEnv)
			return 1
		}
		hmacKey = []byte(val)
	}

	var l *ledger.Ledger
	var err error
	if ledgerPath != "" {
		l, err = ledger.LoadJSONL(ledgerPath, hmacKey)
		if err != nil {
			fmt.Fprintf(stderr, "load ledger %s: %v\n", ledgerPath, err)
			return 1
		}
	} else {
		l = ledger.New(hmacKey)
	}

	reg, err := verifier.NewDefaultRegistry()
	if err != nil {
		fmt.Fprintf(stderr, "init registry: %v\n", err)
		return 1
	}
	if loadDomain {
		if err := reg.LoadPackJSON(policies.DomainCloudSecPackJSON); err != nil {
			fmt.Fprintf(stderr, "load domain-cloudsec pack: %v\n", err)
			return 1
		}
	}
	for _, pf := range policyFiles {
		if err := reg.LoadPackFile(pf); err != nil {
			fmt.Fprintf(stderr, "load policy pack %s: %v\n", pf, err)
			return 1
		}
	}

	var catalog *verifier.CapabilityCatalog
	switch catalogFlag {
	case "", "none":
	case "default":
		catalog, err = verifier.NewDefaultCatalog()
		if err != nil {
			fmt.Fprintf(stderr, "load default catalog: %v\n", err)
			return 1
		}
	default:
		catalog = verifier.NewCatalog()
		if err := catalog.LoadPackFile(catalogFlag); err != nil {
			fmt.Fprintf(stderr, "load catalog %s: %v\n", catalogFlag, err)
			return 1
		}
	}

	// Strictly interface-typed so nil stays an untyped nil interface in read-only mode.
	var sfs snapshotfs.SnapshotFS
	var writer ledger.Writer
	if trimmedRoot != "" {
		dirFS, err := snapshotfs.NewDirFS(trimmedRoot, strings.TrimSpace(snapshotID), ir.Plane(strings.TrimSpace(snapshotPlane)), snapshotfs.Limits{MaxFiles: 2048})
		if err != nil {
			fmt.Fprintf(stderr, "init snapshot root %q: %v\n", trimmedRoot, err)
			return 1
		}
		sfs = dirFS
		writer = l
	}

	srv, err := mcp.NewServerWithOptions(mcp.ServerOptions{
		Reader:   l,
		Writer:   writer,
		Registry: reg,
		Catalog:  catalog,
		Snapshot: sfs,
	})
	if err != nil {
		fmt.Fprintf(stderr, "init mcp server: %v\n", err)
		return 1
	}
	if err := srv.Serve(stdin, stdout); err != nil {
		fmt.Fprintf(stderr, "mcp serve error: %v\n", err)
		return 1
	}
	return 0
}
