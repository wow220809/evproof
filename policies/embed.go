package policies

import _ "embed"

// CorePackJSON contains the built-in universal epistemic archetypes and wildcard fallbacks.
//
//go:embed core.json
var CorePackJSON []byte

// DomainCloudSecPackJSON contains domain policy rules for Nginx, Redis, K8s CIS, and Secrets.
//
//go:embed domain-cloudsec.json
var DomainCloudSecPackJSON []byte

// DefaultCatalogJSON contains the default 5-plane datasource capability catalog.
//
//go:embed catalog-default.json
var DefaultCatalogJSON []byte
