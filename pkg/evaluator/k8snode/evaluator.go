package k8snode

import (
	"fmt"
	"strings"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/snapshotfs"
)

const evaluatorName = "evproof-k8snode-config/v1"

// Options configures Kubernetes node (Kubelet + Static Pod) configuration evaluation on SnapshotFS.
type Options struct {
	UnitName    string   // defaults to "kubelet.service"
	ServiceDirs []string // defaults to standard systemd priority order
}

func allK8sSemanticFactKeys() []string {
	return []string{
		"k8s.kubelet.anonymous_auth",
		"k8s.kubelet.authorization_mode",
		"k8s.kubelet.read_only_port_enabled",
		"k8s.kubelet.client_ca_configured",
		"k8s.kubelet.static_pod_path",
		"k8s.apiserver.static_pod_present",
		"k8s.apiserver.anonymous_auth",
		"k8s.apiserver.client_ca_configured",
	}
}

func allK8sNodeFactKeys() []string {
	return append(allK8sSemanticFactKeys(), "k8s.node.config.complete")
}

// Evaluate parses Kubernetes node configuration on sfs across three layers:
//  1. Systemd unit & drop-in discovery ([Service] Environment, EnvironmentFile, ExecStart)
//  2. Kubelet 4-layer precedence (CLI Flags > --config-dir *.conf > --config YAML > defaults)
//  3. Dynamic Static Pod discovery for kube-apiserver strictly from effective staticPodPath
//
// SECURITY: Raw EnvironmentFile values are NEVER echoed into Facts, OverrideChain,
// CoverageGaps, SymbolicUnknowns, or errors.
func Evaluate(w ledger.Writer, sfs snapshotfs.SnapshotFS, opts Options) (ir.EvidenceAtom, error) {
	if w == nil {
		return ir.EvidenceAtom{}, fmt.Errorf("ledger writer must be non-nil")
	}
	if sfs == nil {
		return ir.EvidenceAtom{}, fmt.Errorf("snapshotfs must be non-nil")
	}

	unitName := strings.TrimSpace(opts.UnitName)
	if unitName == "" {
		unitName = "kubelet.service"
	}

	sysRes, err := resolveSystemdService(sfs, unitName, opts.ServiceDirs)
	if err != nil {
		return ir.EvidenceAtom{}, err
	}

	kubRes := resolveKubeletConfig(sfs, sysRes)

	upstreamStaticPodTainted := sysRes.tainted || kubRes.globalTainted || kubRes.taintStaticPodPath
	apiRes := resolveStaticPodApiserver(sfs, kubRes.staticPodPath, upstreamStaticPodTainted)

	gaps := make([]ir.CoverageGap, 0, len(sysRes.gaps)+len(kubRes.gaps)+len(apiRes.gaps))
	gaps = append(gaps, sysRes.gaps...)
	gaps = append(gaps, kubRes.gaps...)
	gaps = append(gaps, apiRes.gaps...)

	unknowns := make([]ir.SymbolicUnknown, 0, len(sysRes.unknowns)+len(kubRes.unknowns)+len(apiRes.unknowns))
	unknowns = append(unknowns, sysRes.unknowns...)
	unknowns = append(unknowns, kubRes.unknowns...)
	unknowns = append(unknowns, apiRes.unknowns...)

	// Build Kubelet facts with strict taint propagation.
	anonVal := kubRes.anonymousAuth
	anonPol := boolToTruth(anonVal)
	anonChain := kubRes.anonymousAuthChain
	if kubRes.globalTainted || kubRes.taintAnon {
		anonVal = false
		anonPol = ir.TruthUnknown
	}

	authzVal := kubRes.authorizationMode
	authzPol := authorizationModePolarity(authzVal)
	authzChain := kubRes.authzChain
	if kubRes.globalTainted || kubRes.taintAuthz {
		authzVal = ""
		authzPol = ir.TruthUnknown
	}

	roEnabled := kubRes.readOnlyPort > 0
	roPol := boolToTruth(roEnabled)
	roChain := kubRes.readOnlyChain
	if kubRes.globalTainted || kubRes.taintROPort {
		roEnabled = false
		roPol = ir.TruthUnknown
	}

	clientCAVal := strings.TrimSpace(kubRes.clientCAFile) != ""
	clientCAPol := boolToTruth(clientCAVal)
	clientCAChain := kubRes.clientCAChain
	if kubRes.globalTainted || kubRes.taintClientCA {
		clientCAVal = false
		clientCAPol = ir.TruthUnknown
	}

	staticPodVal := strings.TrimSpace(kubRes.staticPodPath)
	staticPodPol := boolToTruth(staticPodVal != "")
	staticPodChain := kubRes.staticPodPathChain
	if kubRes.globalTainted || kubRes.taintStaticPodPath {
		staticPodVal = ""
		staticPodPol = ir.TruthUnknown
	}

	configComplete := len(gaps) == 0

	facts := []ir.Fact{
		{
			Key:           "k8s.kubelet.anonymous_auth",
			Value:         anonVal,
			Polarity:      anonPol,
			OverrideChain: anonChain,
		},
		{
			Key:           "k8s.kubelet.authorization_mode",
			Value:         authzVal,
			Polarity:      authzPol,
			OverrideChain: authzChain,
		},
		{
			Key:           "k8s.kubelet.read_only_port_enabled",
			Value:         roEnabled,
			Polarity:      roPol,
			OverrideChain: roChain,
		},
		{
			Key:           "k8s.kubelet.client_ca_configured",
			Value:         clientCAVal,
			Polarity:      clientCAPol,
			OverrideChain: clientCAChain,
		},
		{
			Key:           "k8s.kubelet.static_pod_path",
			Value:         staticPodVal,
			Polarity:      staticPodPol,
			OverrideChain: staticPodChain,
		},
		{
			Key:           "k8s.apiserver.static_pod_present",
			Value:         apiRes.present,
			Polarity:      apiRes.presentPol,
			OverrideChain: apiRes.presentChain,
		},
		{
			Key:           "k8s.apiserver.anonymous_auth",
			Value:         apiRes.anonymousAuth,
			Polarity:      apiRes.anonymousAuthPol,
			OverrideChain: apiRes.anonymousAuthChain,
		},
		{
			Key:           "k8s.apiserver.client_ca_configured",
			Value:         apiRes.clientCA,
			Polarity:      apiRes.clientCAPol,
			OverrideChain: apiRes.clientCAChain,
		},
		{
			Key:      "k8s.node.config.complete",
			Value:    configComplete,
			Polarity: boolToTruth(configComplete),
		},
	}

	atom := ir.EvidenceAtom{
		Plane:    sfs.Plane(),
		Strength: ir.StrengthConfiguredIntent,
		Subject: ir.Subject{
			TargetID:  sfs.RootID(),
			Component: "k8snode",
		},
		Provenance: ir.Provenance{
			Path:          sysRes.baseUnitPath,
			ContentSHA256: sysRes.provenanceSHA,
			Evaluator:     evaluatorName,
		},
		Facts:            facts,
		CoverageGaps:     gaps,
		SymbolicUnknowns: unknowns,
	}
	return w.Append(atom)
}

func authorizationModePolarity(mode string) ir.TruthValue {
	switch mode {
	case "AlwaysAllow":
		return ir.TruthTrue
	case "Webhook":
		return ir.TruthFalse
	default:
		return ir.TruthUnknown
	}
}

func boolToTruth(b bool) ir.TruthValue {
	if b {
		return ir.TruthTrue
	}
	return ir.TruthFalse
}
