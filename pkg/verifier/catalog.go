package verifier

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/policies"
)

// CostTier ranks producer execution cost so cheap read-only APIs are preferred
// over heavy operations like on-demand disk mounts.
type CostTier string

const (
	CostLow    CostTier = "low"
	CostMedium CostTier = "medium"
	CostHigh   CostTier = "high"
)

func costRank(c CostTier) int {
	switch c {
	case CostLow:
		return 0
	case CostMedium:
		return 1
	case CostHigh:
		return 2
	default:
		return 3
	}
}

func validateCostTier(c CostTier) error {
	switch c {
	case CostLow, CostMedium, CostHigh:
		return nil
	default:
		return fmt.Errorf("unknown cost_tier %q", c)
	}
}

// Capability declares a read-only evidence producer available in the environment.
type Capability struct {
	ToolName         string     `json:"tool_name"`
	DataSource       string     `json:"data_source"`
	ProvidesPlanes   []ir.Plane `json:"provides_planes"`
	CostTier         CostTier   `json:"cost_tier"`
	RequiresApproval bool       `json:"requires_approval"`
	Description      string     `json:"description,omitempty"`
}

// CapabilityPack is a versioned JSON-loadable collection of producer capabilities.
type CapabilityPack struct {
	CatalogID    string       `json:"catalog_id"`
	Version      string       `json:"version"`
	Description  string       `json:"description,omitempty"`
	Capabilities []Capability `json:"capabilities"`
}

// CapabilityCatalog maps missing evidence planes to available read-only producers
// without embedding any I/O or cloud credentials inside the Proof Verifier.
type CapabilityCatalog struct {
	mu   sync.RWMutex
	caps map[string]Capability
}

// NewCatalog returns an empty CapabilityCatalog.
func NewCatalog() *CapabilityCatalog {
	return &CapabilityCatalog{
		caps: make(map[string]Capability),
	}
}

// NewDefaultCatalog returns a CapabilityCatalog pre-loaded with policies/catalog-default.json.
func NewDefaultCatalog() (*CapabilityCatalog, error) {
	cat := NewCatalog()
	if err := cat.LoadPackJSON(policies.DefaultCatalogJSON); err != nil {
		return nil, fmt.Errorf("load default capability catalog: %w", err)
	}
	return cat, nil
}

// LoadPackJSON decodes (rejecting trailing JSON tokens) and atomically registers a CapabilityPack.
func (c *CapabilityCatalog) LoadPackJSON(raw []byte) error {
	var pack CapabilityPack
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&pack); err != nil {
		return fmt.Errorf("decode capability catalog JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fmt.Errorf("decode capability catalog JSON: unexpected trailing content")
	}
	return c.RegisterPack(pack)
}

// LoadPackFile reads and atomically registers a CapabilityPack JSON file from disk.
func (c *CapabilityCatalog) LoadPackFile(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return c.LoadPackJSON(raw)
}

// RegisterPack validates the entire pack atomically before mutating catalog state.
func (c *CapabilityCatalog) RegisterPack(pack CapabilityPack) error {
	if strings.TrimSpace(pack.CatalogID) == "" {
		return fmt.Errorf("capability pack requires non-empty catalog_id")
	}
	if len(pack.Capabilities) == 0 {
		return fmt.Errorf("capability pack %q contains no capabilities", pack.CatalogID)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	staged := make(map[string]Capability, len(pack.Capabilities))
	for i, capItem := range pack.Capabilities {
		if err := validateCapability(capItem); err != nil {
			return fmt.Errorf("catalog %q capabilities[%d] (%s): %w", pack.CatalogID, i, capItem.ToolName, err)
		}
		if _, dup := staged[capItem.ToolName]; dup {
			return fmt.Errorf("catalog %q: duplicate tool_name %q", pack.CatalogID, capItem.ToolName)
		}
		if _, exists := c.caps[capItem.ToolName]; exists {
			return fmt.Errorf("catalog %q: tool_name %q already registered", pack.CatalogID, capItem.ToolName)
		}
		staged[capItem.ToolName] = cloneCapability(capItem)
	}

	for name, item := range staged {
		c.caps[name] = item
	}
	return nil
}

func validateCapability(capItem Capability) error {
	if strings.TrimSpace(capItem.ToolName) == "" {
		return fmt.Errorf("empty tool_name")
	}
	if strings.TrimSpace(capItem.DataSource) == "" {
		return fmt.Errorf("empty data_source")
	}
	if err := validateCostTier(capItem.CostTier); err != nil {
		return err
	}
	if len(capItem.ProvidesPlanes) == 0 {
		return fmt.Errorf("provides_planes must not be empty")
	}
	for _, p := range capItem.ProvidesPlanes {
		if err := ir.ValidatePlane(p); err != nil {
			return err
		}
	}
	return nil
}

// List returns deep-cloned copies of all registered capabilities sorted by (CostRank, RequiresApproval, ToolName).
func (c *CapabilityCatalog) List() []Capability {
	if c == nil {
		return []Capability{}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	out := make([]Capability, 0, len(c.caps))
	for _, item := range c.caps {
		out = append(out, cloneCapability(item))
	}
	sort.Slice(out, func(i, j int) bool {
		if costRank(out[i].CostTier) != costRank(out[j].CostTier) {
			return costRank(out[i].CostTier) < costRank(out[j].CostTier)
		}
		if out[i].RequiresApproval != out[j].RequiresApproval {
			return !out[i].RequiresApproval
		}
		return out[i].ToolName < out[j].ToolName
	})
	return out
}

// EnrichRemediation returns a copy of report whose missing-plane remediations are
// annotated with SuggestedProducers and UnavailablePlanes from cat. If NO producer
// can supply any missing plane, Action switches to ActionDowngradeVerdict.
func EnrichRemediation(report VerificationReport, cat *CapabilityCatalog) VerificationReport {
	out := report
	if report.ObservedPlanes != nil {
		out.ObservedPlanes = append([]ir.Plane(nil), report.ObservedPlanes...)
	}
	if report.Violations == nil {
		return out
	}
	out.Violations = make([]Violation, len(report.Violations))
	caps := cat.List()

	for i, v := range report.Violations {
		vc := v
		if v.Remediation != nil {
			rc := *v.Remediation
			if v.Remediation.MissingPlanes != nil {
				rc.MissingPlanes = append([]ir.Plane(nil), v.Remediation.MissingPlanes...)
			}
			if v.Remediation.MissingGapIDs != nil {
				rc.MissingGapIDs = append([]string(nil), v.Remediation.MissingGapIDs...)
			}
			if v.Remediation.SuggestedProducers != nil {
				rc.SuggestedProducers = append([]ProducerSuggestion(nil), v.Remediation.SuggestedProducers...)
			}
			if v.Remediation.UnavailablePlanes != nil {
				rc.UnavailablePlanes = append([]ir.Plane(nil), v.Remediation.UnavailablePlanes...)
			}

			if cat != nil && len(rc.MissingPlanes) > 0 {
				var suggestions []ProducerSuggestion
				var unavailable []ir.Plane
				seenSugg := make(map[string]struct{})

				for _, mp := range rc.MissingPlanes {
					matchedAny := false
					for _, capItem := range caps {
						for _, provided := range capItem.ProvidesPlanes {
							if ir.PlaneMatches(provided, mp) {
								matchedAny = true
								key := capItem.ToolName + "\x00" + string(mp)
								if _, dup := seenSugg[key]; !dup {
									seenSugg[key] = struct{}{}
									suggestions = append(suggestions, ProducerSuggestion{
										ToolName:         capItem.ToolName,
										DataSource:       capItem.DataSource,
										MatchedPlane:     mp,
										CostTier:         capItem.CostTier,
										RequiresApproval: capItem.RequiresApproval,
									})
								}
							}
						}
					}
					if !matchedAny {
						unavailable = append(unavailable, mp)
					}
				}

				sort.Slice(suggestions, func(a, b int) bool {
					if costRank(suggestions[a].CostTier) != costRank(suggestions[b].CostTier) {
						return costRank(suggestions[a].CostTier) < costRank(suggestions[b].CostTier)
					}
					if suggestions[a].RequiresApproval != suggestions[b].RequiresApproval {
						return !suggestions[a].RequiresApproval
					}
					if suggestions[a].ToolName != suggestions[b].ToolName {
						return suggestions[a].ToolName < suggestions[b].ToolName
					}
					return suggestions[a].MatchedPlane < suggestions[b].MatchedPlane
				})

				rc.SuggestedProducers = suggestions
				rc.UnavailablePlanes = dedupeSortPlanes(unavailable)
				if len(suggestions) == 0 && len(unavailable) > 0 {
					rc.Action = ActionDowngradeVerdict
				}
			}
			vc.Remediation = &rc
		}
		out.Violations[i] = vc
	}
	return out
}

func cloneCapability(item Capability) Capability {
	cp := item
	if item.ProvidesPlanes != nil {
		cp.ProvidesPlanes = append([]ir.Plane(nil), item.ProvidesPlanes...)
	}
	return cp
}
