package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/wow220809/evproof/pkg/adapter/nginxdiscovery"
	"github.com/wow220809/evproof/pkg/adapter/secretscan"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/mcp"
	"github.com/wow220809/evproof/pkg/verifier"
	"github.com/wow220809/evproof/policies"
)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	var (
		ledgerPath     string
		hmacKeyEnv     string
		catalogFlag    string
		loadDomain     bool
		nginxFindings  multiFlag
		secretFindings multiFlag
		policyFiles    multiFlag
	)

	flag.StringVar(&ledgerPath, "ledger", "", "optional path to existing evidence ledger JSONL file")
	flag.StringVar(&hmacKeyEnv, "hmac-env", "", "optional env var name holding session HMAC key (fails closed if unset/empty)")
	flag.StringVar(&catalogFlag, "catalog", "default", "capability catalog: 'default' (embedded), 'none', or path to JSON file")
	flag.BoolVar(&loadDomain, "domain-cloudsec", true, "load embedded domain-cloudsec policy pack")
	flag.Var(&nginxFindings, "nginx-findings", "path to readonly-nginx-discovery findings.json (repeatable)")
	flag.Var(&secretFindings, "secret-findings", "path to secret-scan findings .json or .json.gz (repeatable)")
	flag.Var(&policyFiles, "policy", "path to additional policy pack JSON file (repeatable)")
	flag.Parse()

	var hmacKey []byte
	if hmacKeyEnv != "" {
		val, ok := os.LookupEnv(hmacKeyEnv)
		if !ok || val == "" {
			fmt.Fprintf(os.Stderr, "fail-closed: --hmac-env %q is unset or empty\n", hmacKeyEnv)
			os.Exit(1)
		}
		hmacKey = []byte(val)
	}

	var l *ledger.Ledger
	var err error
	if ledgerPath != "" {
		l, err = ledger.LoadJSONL(ledgerPath, hmacKey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "load ledger %s: %v\n", ledgerPath, err)
			os.Exit(1)
		}
	} else {
		l = ledger.New(hmacKey)
	}

	for _, nf := range nginxFindings {
		if _, err := nginxdiscovery.IngestFile(l, nf); err != nil {
			fmt.Fprintf(os.Stderr, "ingest nginx findings %s: %v\n", nf, err)
			os.Exit(1)
		}
	}
	for _, sf := range secretFindings {
		if _, err := secretscan.IngestFile(l, sf, secretscan.Options{}); err != nil {
			fmt.Fprintf(os.Stderr, "ingest secret findings %s: %v\n", sf, err)
			os.Exit(1)
		}
	}

	reg, err := verifier.NewDefaultRegistry()
	if err != nil {
		fmt.Fprintf(os.Stderr, "init registry: %v\n", err)
		os.Exit(1)
	}
	if loadDomain {
		if err := reg.LoadPackJSON(policies.DomainCloudSecPackJSON); err != nil {
			fmt.Fprintf(os.Stderr, "load domain-cloudsec pack: %v\n", err)
			os.Exit(1)
		}
	}
	for _, pf := range policyFiles {
		if err := reg.LoadPackFile(pf); err != nil {
			fmt.Fprintf(os.Stderr, "load policy pack %s: %v\n", pf, err)
			os.Exit(1)
		}
	}

	var catalog *verifier.CapabilityCatalog
	switch catalogFlag {
	case "", "none":
	case "default":
		catalog, err = verifier.NewDefaultCatalog()
		if err != nil {
			fmt.Fprintf(os.Stderr, "load default catalog: %v\n", err)
			os.Exit(1)
		}
	default:
		catalog = verifier.NewCatalog()
		if err := catalog.LoadPackFile(catalogFlag); err != nil {
			fmt.Fprintf(os.Stderr, "load catalog %s: %v\n", catalogFlag, err)
			os.Exit(1)
		}
	}

	srv := mcp.NewServerWithCatalog(l, reg, catalog)
	if err := srv.Serve(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "mcp serve error: %v\n", err)
		os.Exit(1)
	}
}
