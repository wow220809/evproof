package k8setcd

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/wow220809/evproof/pkg/snapshotfs"
)

// Compile-time immutable routing key-prefix allowlist.
// SECURITY INVARIANT: MCP callers can NEVER widen this list or query /registry/secrets/,
// /apisix/consumers/, /apisix/ssls/, or /apisix/global_rules/.
var allowlistedRoutePrefixes = []string{
	"/registry/traefik.containo.us/ingressroutes/",
	"/registry/traefik.containo.us/ingressroutetcps/",
	"/registry/traefik.containo.us/middlewares/",
	"/registry/projectcontour.io/httpproxies/",
	"/registry/ingress/",
	"/registry/networking.k8s.io/ingresses/",
	"/registry/configmaps/traefik/",
	"/apisix/routes/",
	"/apisix/upstreams/",
	"/apisix/services/",
}

const (
	maxActiveEntries     = 4096
	maxActiveBytes       = 32 << 20 // 32 MiB retained sanitized object budget
	maxSingleObjectBytes = 512 << 10
)

var k8sProtoMagic = []byte{'k', '8', 's', 0}

// isAllowlistedKey checks whether an etcd key is permitted by the compile-time allowlist.
// Explicitly denies any secret/credential/SSL/consumer/init_dir key as defense in depth.
func isAllowlistedKey(key []byte) (matchedPrefix string, ok bool) {
	if len(key) == 0 ||
		bytes.Contains(key, []byte("/secrets/")) ||
		bytes.Contains(key, []byte("/consumers/")) ||
		bytes.Contains(key, []byte("/ssls/")) ||
		bytes.Contains(key, []byte("/global_rules/")) ||
		bytes.Contains(key, []byte("/plugin_configs/")) ||
		bytes.HasSuffix(key, []byte("/init_dir")) {
		return "", false
	}
	for _, p := range allowlistedRoutePrefixes {
		if len(key) >= len(p) && string(key[:len(p)]) == p {
			return p, true
		}
	}
	return "", false
}

// validatePrefixFilter enforces that an optional caller-supplied prefix filter is either
// empty or a strict sub-prefix of one of the compile-time allowlisted prefixes.
func validatePrefixFilter(filter string) error {
	if filter == "" {
		return nil
	}
	if strings.Contains(filter, "/secrets/") || strings.ContainsRune(filter, '\x00') {
		return fmt.Errorf("prefix_filter %q is outside hardcoded routing allowlist", filter)
	}
	for _, p := range allowlistedRoutePrefixes {
		if strings.HasPrefix(filter, p) {
			return nil
		}
	}
	return fmt.Errorf("prefix_filter %q is outside hardcoded routing allowlist", filter)
}

// classifyRevKey classifies an etcd v3 MVCC revision key in bucket "key".
// Format per go.etcd.io/etcd/server/storage/mvcc/revision.go:
//   - PUT:    8-byte BE main + '_' + 8-byte BE sub (17 bytes)
//   - DELETE: 8-byte BE main + '_' + 8-byte BE sub + 't' (18 bytes)
func classifyRevKey(revKey []byte) (isMVCC bool, isTombstone bool) {
	if len(revKey) == 17 && revKey[8] == '_' {
		return true, false
	}
	if len(revKey) == 18 && revKey[8] == '_' && revKey[17] == 't' {
		return true, true
	}
	return false, false
}

// scanMVCCKeyValue performs a field-order-independent, zero-copy protobuf scan over
// mvccpb.KeyValue (field 1=key, field 3=mod_revision, field 5=value).
// Returns slices aliasing raw so callers can check allowlist BEFORE any allocation.
func scanMVCCKeyValue(raw []byte) (keySlice []byte, modRev int64, valSlice []byte, err error) {
	off := 0
	for off < len(raw) {
		fieldNum, wireType, n, perr := readProtoTag(raw[off:])
		if perr != nil {
			return nil, 0, nil, perr
		}
		off += n
		switch wireType {
		case 0: // varint
			v, vn, verr := readProtoVarint(raw[off:])
			if verr != nil {
				return nil, 0, nil, verr
			}
			off += vn
			if fieldNum == 3 {
				modRev = int64(v)
			}
		case 2: // length-delimited
			b, bn, berr := readProtoBytes(raw[off:])
			if berr != nil {
				return nil, 0, nil, berr
			}
			off += bn
			if fieldNum == 1 {
				keySlice = b
			} else if fieldNum == 5 {
				valSlice = b
			}
		default:
			sn, serr := skipProtoField(raw[off:], wireType)
			if serr != nil {
				return nil, 0, nil, serr
			}
			off += sn
		}
	}
	return keySlice, modRev, valSlice, nil
}

type decodedRouteObject struct {
	EtcdKey       string
	MatchedPrefix string
	Kind          string
	APIVersion    string
	Namespace     string
	Name          string
	ModRevision   int64
	ContentJSON   string
	Truncated     bool
	DecodeErr     string
}

func decodeAndSanitizeK8sValue(etcdKey, matchedPrefix string, modRev int64, val []byte) decodedRouteObject {
	obj := decodedRouteObject{
		EtcdKey:       etcdKey,
		MatchedPrefix: matchedPrefix,
		ModRevision:   modRev,
	}
	trimmed := bytes.TrimSpace(val)
	if len(trimmed) == 0 {
		obj.DecodeErr = "empty value payload"
		return obj
	}

	var decodedMap map[string]any
	var err error
	switch {
	case trimmed[0] == '{':
		decodedMap, err = decodeAndSanitizeJSON(trimmed, matchedPrefix == "/registry/configmaps/traefik/")
	case len(val) >= len(k8sProtoMagic) && bytes.Equal(val[:4], k8sProtoMagic):
		decodedMap, err = decodeK8sProtoEnvelope(val[4:], matchedPrefix)
		if err == nil && decodedMap != nil {
			redactJSONStringsInPlace(decodedMap)
		}
	default:
		err = fmt.Errorf("unsupported etcd value encoding (first byte 0x%02x)", val[0])
	}
	if err != nil {
		obj.DecodeErr = err.Error()
		return obj
	}

	if v, ok := decodedMap["apiVersion"].(string); ok {
		obj.APIVersion = v
	}
	if v, ok := decodedMap["kind"].(string); ok {
		obj.Kind = v
	}
	if md, ok := decodedMap["metadata"].(map[string]any); ok {
		if v, ok := md["namespace"].(string); ok {
			obj.Namespace = v
		}
		if v, ok := md["name"].(string); ok {
			obj.Name = v
		}
	}
	if strings.HasPrefix(matchedPrefix, "/apisix/") {
		sanitizeAPISIXObjectMap(decodedMap)
		switch matchedPrefix {
		case "/apisix/routes/":
			obj.Kind = "APISIXRoute"
		case "/apisix/upstreams/":
			obj.Kind = "APISIXUpstream"
		case "/apisix/services/":
			obj.Kind = "APISIXService"
		}
		if obj.Name == "" {
			if n, ok := decodedMap["name"].(string); ok && strings.TrimSpace(n) != "" {
				obj.Name = strings.TrimSpace(n)
			} else if id, ok := decodedMap["id"].(string); ok && strings.TrimSpace(id) != "" {
				obj.Name = strings.TrimSpace(id)
			}
		}
	}

	compact, merr := json.Marshal(decodedMap)
	if merr != nil {
		obj.DecodeErr = fmt.Sprintf("marshal sanitized json: %v", merr)
		return obj
	}
	if len(compact) > maxSingleObjectBytes {
		obj.ContentJSON = string(truncateUTF8(compact, maxSingleObjectBytes))
		obj.Truncated = true
	} else {
		obj.ContentJSON = string(compact)
	}
	return obj
}

func truncateUTF8(b []byte, maxBytes int) []byte {
	if len(b) <= maxBytes {
		return b
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(b[cut]) {
		cut--
	}
	if cut == 0 {
		return b[:maxBytes]
	}
	return b[:cut]
}

func decodeAndSanitizeJSON(raw []byte, isConfigMap bool) (map[string]any, error) {
	if !json.Valid(raw) {
		return nil, fmt.Errorf("invalid JSON payload")
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("unmarshal JSON: %w", err)
	}
	if m == nil {
		return nil, fmt.Errorf("null JSON object")
	}
	sanitizeK8sObjectMap(m, isConfigMap)
	return m, nil
}

func sanitizeK8sObjectMap(m map[string]any, isConfigMap bool) {
	if md, ok := m["metadata"].(map[string]any); ok {
		delete(md, "managedFields")
		if ann, ok := md["annotations"].(map[string]any); ok {
			delete(ann, "kubectl.kubernetes.io/last-applied-configuration")
			for k, v := range ann {
				if s, ok := v.(string); ok {
					ann[k] = snapshotfs.RedactSecretLines(s)
				}
			}
		}
	}
	if isConfigMap {
		if dataMap, ok := m["data"].(map[string]any); ok {
			for k, v := range dataMap {
				if s, ok := v.(string); ok {
					dataMap[k] = snapshotfs.RedactSecretLines(s)
				}
			}
		}
		// Never expose opaque binaryData from ConfigMaps.
		delete(m, "binaryData")
	}
	// Recursively redact PEM private keys / URI creds / Auth headers in all remaining string values
	// without running key=value regexes over JSON keys (preserving e.g. tls.secretName).
	redactJSONStringsInPlace(m)
}

func isSensitiveHeaderKey(k string) bool {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key":
		return true
	default:
		return false
	}
}

var apisixSensitiveAuthPlugins = map[string]bool{
	"key-auth":       true,
	"basic-auth":     true,
	"jwt-auth":       true,
	"hmac-auth":      true,
	"openid-connect": true,
	"ldap-auth":      true,
	"forward-auth":   true,
	"wolf-rbac":      true,
	"authz-casbin":   true,
	"authz-casdoor":  true,
	"authz-keycloak": true,
	"cas-auth":       true,
}

func isAPISIXSecretKey(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	switch lk {
	case "key", "password", "pass", "secret", "token", "client_secret", "client_key", "private_key", "cert", "client_cert", "admin_key":
		return true
	}
	return strings.HasSuffix(lk, "_secret") || strings.HasSuffix(lk, "_password") || strings.HasSuffix(lk, "_token") || strings.HasSuffix(lk, "_key")
}

func sanitizeAPISIXObjectMap(m map[string]any) {
	if plugins, ok := m["plugins"].(map[string]any); ok {
		for pname := range plugins {
			if apisixSensitiveAuthPlugins[strings.ToLower(strings.TrimSpace(pname))] {
				plugins[pname] = map[string]any{"_redacted": true}
			}
		}
	}
	redactAPISIXMapRecursive(m)
}

func redactAPISIXMapRecursive(v any) {
	switch cur := v.(type) {
	case map[string]any:
		for k, val := range cur {
			if isAPISIXSecretKey(k) {
				cur[k] = "[REDACTED]"
				continue
			}
			redactAPISIXMapRecursive(val)
		}
	case []any:
		for _, item := range cur {
			redactAPISIXMapRecursive(item)
		}
	}
}

func redactJSONStringsInPlace(v any) any {
	switch cur := v.(type) {
	case string:
		return snapshotfs.RedactSecretValue(cur)
	case map[string]any:
		for k, val := range cur {
			if isSensitiveHeaderKey(k) {
				if _, isStr := val.(string); isStr {
					cur[k] = "[REDACTED]"
					continue
				}
			}
			cur[k] = redactJSONStringsInPlace(val)
		}
		return cur
	case []any:
		for i, val := range cur {
			cur[i] = redactJSONStringsInPlace(val)
		}
		return cur
	default:
		return v
	}
}

// decodeK8sProtoEnvelope decodes a Kubernetes protobuf-enveloped object (after 4-byte "k8s\x00" magic).
// Cross-referenced with k8s.io/apimachinery/pkg/runtime/generated.proto (Unknown, TypeMeta).
func decodeK8sProtoEnvelope(payload []byte, matchedPrefix string) (map[string]any, error) {
	var apiVersion, kind, contentEncoding, contentType string
	var rawObj []byte

	off := 0
	for off < len(payload) {
		fn, wt, n, err := readProtoTag(payload[off:])
		if err != nil {
			return nil, fmt.Errorf("runtime.Unknown tag: %w", err)
		}
		off += n
		if wt == 2 {
			b, bn, err := readProtoBytes(payload[off:])
			if err != nil {
				return nil, fmt.Errorf("runtime.Unknown field %d: %w", fn, err)
			}
			off += bn
			switch fn {
			case 1: // TypeMeta
				apiVersion, kind, err = decodeTypeMeta(b)
				if err != nil {
					return nil, err
				}
			case 2: // raw
				rawObj = b
			case 3: // contentEncoding
				contentEncoding = string(b)
			case 4: // contentType
				contentType = string(b)
			}
		} else {
			sn, err := skipProtoField(payload[off:], wt)
			if err != nil {
				return nil, err
			}
			off += sn
		}
	}

	if contentEncoding != "" {
		return nil, fmt.Errorf("unsupported runtime.Unknown contentEncoding %q", contentEncoding)
	}
	if contentType != "" && contentType != "application/vnd.kubernetes.protobuf" && contentType != "application/json" {
		return nil, fmt.Errorf("unsupported runtime.Unknown contentType %q", contentType)
	}
	if contentType == "application/json" || (len(rawObj) > 0 && rawObj[0] == '{') {
		return decodeAndSanitizeJSON(rawObj, kind == "ConfigMap" || matchedPrefix == "/registry/configmaps/traefik/")
	}

	switch {
	case kind == "ConfigMap" || matchedPrefix == "/registry/configmaps/traefik/":
		return decodeConfigMapProto(apiVersion, rawObj)
	case kind == "Ingress" || matchedPrefix == "/registry/ingress/" || matchedPrefix == "/registry/networking.k8s.io/ingresses/":
		return decodeIngressProto(apiVersion, rawObj)
	default:
		return nil, fmt.Errorf("unsupported protobuf kind %q (apiVersion=%q)", kind, apiVersion)
	}
}

func decodeTypeMeta(b []byte) (apiVersion, kind string, err error) {
	off := 0
	for off < len(b) {
		fn, wt, n, perr := readProtoTag(b[off:])
		if perr != nil {
			return "", "", perr
		}
		off += n
		if wt == 2 {
			s, sn, serr := readProtoBytes(b[off:])
			if serr != nil {
				return "", "", serr
			}
			off += sn
			if fn == 1 {
				apiVersion = string(s)
			} else if fn == 2 {
				kind = string(s)
			}
		} else {
			sn, serr := skipProtoField(b[off:], wt)
			if serr != nil {
				return "", "", serr
			}
			off += sn
		}
	}
	return apiVersion, kind, nil
}

// decodeObjectMetaProto decodes k8s.io/apimachinery/pkg/apis/meta/v1 ObjectMeta:
// name=1, namespace=3, labels=11, annotations=12.
func decodeObjectMetaProto(b []byte) (map[string]any, error) {
	md := make(map[string]any)
	labels := make(map[string]any)
	annotations := make(map[string]any)
	off := 0
	for off < len(b) {
		fn, wt, n, err := readProtoTag(b[off:])
		if err != nil {
			return nil, err
		}
		off += n
		if wt == 2 {
			val, vn, verr := readProtoBytes(b[off:])
			if verr != nil {
				return nil, verr
			}
			off += vn
			switch fn {
			case 1:
				md["name"] = string(val)
			case 3:
				md["namespace"] = string(val)
			case 11:
				mk, mv, merr := decodeProtoStringMapEntry(val)
				if merr != nil {
					return nil, merr
				}
				labels[mk] = mv
			case 12:
				mk, mv, merr := decodeProtoStringMapEntry(val)
				if merr != nil {
					return nil, merr
				}
				if mk == "kubectl.kubernetes.io/last-applied-configuration" {
					continue
				}
				annotations[mk] = snapshotfs.RedactSecretLines(mv)
			}
		} else {
			sn, serr := skipProtoField(b[off:], wt)
			if serr != nil {
				return nil, serr
			}
			off += sn
		}
	}
	if len(labels) > 0 {
		md["labels"] = labels
	}
	if len(annotations) > 0 {
		md["annotations"] = annotations
	}
	return md, nil
}

// decodeConfigMapProto decodes k8s.io/api/core/v1 ConfigMap: metadata=1, data=2.
func decodeConfigMapProto(apiVersion string, b []byte) (map[string]any, error) {
	if apiVersion == "" {
		apiVersion = "v1"
	}
	out := map[string]any{
		"apiVersion": apiVersion,
		"kind":       "ConfigMap",
	}
	dataMap := make(map[string]any)
	off := 0
	for off < len(b) {
		fn, wt, n, err := readProtoTag(b[off:])
		if err != nil {
			return nil, err
		}
		off += n
		if wt == 2 {
			val, vn, verr := readProtoBytes(b[off:])
			if verr != nil {
				return nil, verr
			}
			off += vn
			switch fn {
			case 1: // metadata
				md, merr := decodeObjectMetaProto(val)
				if merr != nil {
					return nil, merr
				}
				out["metadata"] = md
			case 2: // data map<string, string>
				mk, mv, merr := decodeProtoStringMapEntry(val)
				if merr != nil {
					return nil, merr
				}
				dataMap[mk] = snapshotfs.RedactSecretLines(mv)
			}
		} else {
			sn, serr := skipProtoField(b[off:], wt)
			if serr != nil {
				return nil, serr
			}
			off += sn
		}
	}
	if len(dataMap) > 0 {
		out["data"] = dataMap
	}
	return out, nil
}

// decodeIngressProto decodes k8s.io/api/networking/v1 and extensions/v1beta1 (networking/v1beta1)
// Ingress protobuf wire schemas: metadata=1, spec=2.
func decodeIngressProto(apiVersion string, b []byte) (map[string]any, error) {
	if apiVersion == "" {
		apiVersion = "networking.k8s.io/v1"
	}
	out := map[string]any{
		"apiVersion": apiVersion,
		"kind":       "Ingress",
	}
	off := 0
	for off < len(b) {
		fn, wt, n, err := readProtoTag(b[off:])
		if err != nil {
			return nil, err
		}
		off += n
		if wt == 2 {
			val, vn, verr := readProtoBytes(b[off:])
			if verr != nil {
				return nil, verr
			}
			off += vn
			switch fn {
			case 1:
				md, merr := decodeObjectMetaProto(val)
				if merr != nil {
					return nil, merr
				}
				out["metadata"] = md
			case 2:
				specMap, serr := decodeIngressSpecProto(val)
				if serr != nil {
					return nil, serr
				}
				out["spec"] = specMap
			}
		} else {
			sn, serr := skipProtoField(b[off:], wt)
			if serr != nil {
				return nil, serr
			}
			off += sn
		}
	}
	return out, nil
}

// IngressSpec: defaultBackend=1, tls=2, rules=3, ingressClassName=4.
func decodeIngressSpecProto(b []byte) (map[string]any, error) {
	spec := make(map[string]any)
	var tlsList []any
	var rulesList []any
	off := 0
	for off < len(b) {
		fn, wt, n, err := readProtoTag(b[off:])
		if err != nil {
			return nil, err
		}
		off += n
		if wt == 2 {
			val, vn, verr := readProtoBytes(b[off:])
			if verr != nil {
				return nil, verr
			}
			off += vn
			switch fn {
			case 1:
				be, berr := decodeIngressBackendProto(val)
				if berr != nil {
					return nil, berr
				}
				spec["defaultBackend"] = be
			case 2:
				tlsObj, terr := decodeIngressTLSProto(val)
				if terr != nil {
					return nil, terr
				}
				tlsList = append(tlsList, tlsObj)
			case 3:
				ruleObj, rerr := decodeIngressRuleProto(val)
				if rerr != nil {
					return nil, rerr
				}
				rulesList = append(rulesList, ruleObj)
			case 4:
				spec["ingressClassName"] = string(val)
			}
		} else {
			sn, serr := skipProtoField(b[off:], wt)
			if serr != nil {
				return nil, serr
			}
			off += sn
		}
	}
	if len(tlsList) > 0 {
		spec["tls"] = tlsList
	}
	if len(rulesList) > 0 {
		spec["rules"] = rulesList
	}
	return spec, nil
}

// IngressTLS: hosts=1 (repeated string), secretName=2.
func decodeIngressTLSProto(b []byte) (map[string]any, error) {
	tlsObj := make(map[string]any)
	var hosts []any
	off := 0
	for off < len(b) {
		fn, wt, n, err := readProtoTag(b[off:])
		if err != nil {
			return nil, err
		}
		off += n
		if wt == 2 {
			val, vn, verr := readProtoBytes(b[off:])
			if verr != nil {
				return nil, verr
			}
			off += vn
			if fn == 1 {
				hosts = append(hosts, string(val))
			} else if fn == 2 {
				tlsObj["secretName"] = string(val)
			}
		} else {
			sn, serr := skipProtoField(b[off:], wt)
			if serr != nil {
				return nil, serr
			}
			off += sn
		}
	}
	if len(hosts) > 0 {
		tlsObj["hosts"] = hosts
	}
	return tlsObj, nil
}

// IngressRule: host=1, ingressRuleValue=2 ({http=1 {paths=1}}).
func decodeIngressRuleProto(b []byte) (map[string]any, error) {
	rule := make(map[string]any)
	off := 0
	for off < len(b) {
		fn, wt, n, err := readProtoTag(b[off:])
		if err != nil {
			return nil, err
		}
		off += n
		if wt == 2 {
			val, vn, verr := readProtoBytes(b[off:])
			if verr != nil {
				return nil, verr
			}
			off += vn
			switch fn {
			case 1:
				rule["host"] = string(val)
			case 2:
				httpObj, herr := decodeIngressRuleValueProto(val)
				if herr != nil {
					return nil, herr
				}
				if httpObj != nil {
					rule["http"] = httpObj
				}
			}
		} else {
			sn, serr := skipProtoField(b[off:], wt)
			if serr != nil {
				return nil, serr
			}
			off += sn
		}
	}
	return rule, nil
}

func decodeIngressRuleValueProto(b []byte) (map[string]any, error) {
	off := 0
	for off < len(b) {
		fn, wt, n, err := readProtoTag(b[off:])
		if err != nil {
			return nil, err
		}
		off += n
		if wt == 2 {
			val, vn, verr := readProtoBytes(b[off:])
			if verr != nil {
				return nil, verr
			}
			off += vn
			if fn == 1 {
				return decodeHTTPIngressRuleValueProto(val)
			}
		} else {
			sn, serr := skipProtoField(b[off:], wt)
			if serr != nil {
				return nil, serr
			}
			off += sn
		}
	}
	return nil, nil
}

func decodeHTTPIngressRuleValueProto(b []byte) (map[string]any, error) {
	var paths []any
	off := 0
	for off < len(b) {
		fn, wt, n, err := readProtoTag(b[off:])
		if err != nil {
			return nil, err
		}
		off += n
		if wt == 2 {
			val, vn, verr := readProtoBytes(b[off:])
			if verr != nil {
				return nil, verr
			}
			off += vn
			if fn == 1 {
				pObj, perr := decodeHTTPIngressPathProto(val)
				if perr != nil {
					return nil, perr
				}
				paths = append(paths, pObj)
			}
		} else {
			sn, serr := skipProtoField(b[off:], wt)
			if serr != nil {
				return nil, serr
			}
			off += sn
		}
	}
	return map[string]any{"paths": paths}, nil
}

// HTTPIngressPath: path=1, backend=2, pathType=3.
func decodeHTTPIngressPathProto(b []byte) (map[string]any, error) {
	p := make(map[string]any)
	off := 0
	for off < len(b) {
		fn, wt, n, err := readProtoTag(b[off:])
		if err != nil {
			return nil, err
		}
		off += n
		if wt == 2 {
			val, vn, verr := readProtoBytes(b[off:])
			if verr != nil {
				return nil, verr
			}
			off += vn
			switch fn {
			case 1:
				p["path"] = string(val)
			case 2:
				be, berr := decodeIngressBackendProto(val)
				if berr != nil {
					return nil, berr
				}
				p["backend"] = be
			case 3:
				p["pathType"] = string(val)
			}
		} else {
			sn, serr := skipProtoField(b[off:], wt)
			if serr != nil {
				return nil, serr
			}
			off += sn
		}
	}
	return p, nil
}

// IngressBackend handles disjoint wire fields for BOTH schemas:
//   - v1beta1 (extensions/networking): serviceName=1, servicePort=2 (IntOrString{type=1,intVal=2,strVal=3})
//   - v1 (networking.k8s.io/v1):       service=4 (IngressServiceBackend{name=1, port=2{name=1,number=2}})
func decodeIngressBackendProto(b []byte) (map[string]any, error) {
	be := make(map[string]any)
	off := 0
	for off < len(b) {
		fn, wt, n, err := readProtoTag(b[off:])
		if err != nil {
			return nil, err
		}
		off += n
		if wt == 2 {
			val, vn, verr := readProtoBytes(b[off:])
			if verr != nil {
				return nil, verr
			}
			off += vn
			switch fn {
			case 1: // v1beta1 serviceName
				be["serviceName"] = string(val)
			case 2: // v1beta1 servicePort (IntOrString)
				iosVal, ierr := decodeIntOrStringProto(val)
				if ierr != nil {
					return nil, ierr
				}
				be["servicePort"] = iosVal
			case 4: // v1 IngressServiceBackend
				svc, serr := decodeIngressServiceBackendProto(val)
				if serr != nil {
					return nil, serr
				}
				be["service"] = svc
			}
		} else {
			sn, serr := skipProtoField(b[off:], wt)
			if serr != nil {
				return nil, serr
			}
			off += sn
		}
	}
	return be, nil
}

func decodeIngressServiceBackendProto(b []byte) (map[string]any, error) {
	svc := make(map[string]any)
	off := 0
	for off < len(b) {
		fn, wt, n, err := readProtoTag(b[off:])
		if err != nil {
			return nil, err
		}
		off += n
		if wt == 2 {
			val, vn, verr := readProtoBytes(b[off:])
			if verr != nil {
				return nil, verr
			}
			off += vn
			switch fn {
			case 1:
				svc["name"] = string(val)
			case 2:
				portObj, perr := decodeServiceBackendPortProto(val)
				if perr != nil {
					return nil, perr
				}
				svc["port"] = portObj
			}
		} else {
			sn, serr := skipProtoField(b[off:], wt)
			if serr != nil {
				return nil, serr
			}
			off += sn
		}
	}
	return svc, nil
}

func decodeServiceBackendPortProto(b []byte) (map[string]any, error) {
	port := make(map[string]any)
	off := 0
	for off < len(b) {
		fn, wt, n, err := readProtoTag(b[off:])
		if err != nil {
			return nil, err
		}
		off += n
		switch {
		case fn == 1 && wt == 2:
			val, vn, verr := readProtoBytes(b[off:])
			if verr != nil {
				return nil, verr
			}
			off += vn
			port["name"] = string(val)
		case fn == 2 && wt == 0:
			v, vn, verr := readProtoVarint(b[off:])
			if verr != nil {
				return nil, verr
			}
			off += vn
			port["number"] = int64(int32(v))
		default:
			sn, serr := skipProtoField(b[off:], wt)
			if serr != nil {
				return nil, serr
			}
			off += sn
		}
	}
	return port, nil
}

// IntOrString: type=1 (0=Int, 1=String), intVal=2, strVal=3.
func decodeIntOrStringProto(b []byte) (any, error) {
	var kind int64
	var intVal int64
	var strVal string
	off := 0
	for off < len(b) {
		fn, wt, n, err := readProtoTag(b[off:])
		if err != nil {
			return nil, err
		}
		off += n
		switch {
		case fn == 1 && wt == 0:
			v, vn, verr := readProtoVarint(b[off:])
			if verr != nil {
				return nil, verr
			}
			off += vn
			kind = int64(v)
		case fn == 2 && wt == 0:
			v, vn, verr := readProtoVarint(b[off:])
			if verr != nil {
				return nil, verr
			}
			off += vn
			intVal = int64(int32(v))
		case fn == 3 && wt == 2:
			val, vn, verr := readProtoBytes(b[off:])
			if verr != nil {
				return nil, verr
			}
			off += vn
			strVal = string(val)
		default:
			sn, serr := skipProtoField(b[off:], wt)
			if serr != nil {
				return nil, serr
			}
			off += sn
		}
	}
	if kind == 1 {
		return strVal, nil
	}
	return intVal, nil
}

func decodeProtoStringMapEntry(b []byte) (string, string, error) {
	var k, v string
	off := 0
	for off < len(b) {
		fn, wt, n, err := readProtoTag(b[off:])
		if err != nil {
			return "", "", err
		}
		off += n
		if wt == 2 {
			val, vn, verr := readProtoBytes(b[off:])
			if verr != nil {
				return "", "", verr
			}
			off += vn
			if fn == 1 {
				k = string(val)
			} else if fn == 2 {
				v = string(val)
			}
		} else {
			sn, serr := skipProtoField(b[off:], wt)
			if serr != nil {
				return "", "", serr
			}
			off += sn
		}
	}
	return k, v, nil
}

// --- Minimal zero-dependency protobuf wire primitives ---

func readProtoVarint(b []byte) (uint64, int, error) {
	v, n := binary.Uvarint(b)
	if n <= 0 {
		return 0, 0, fmt.Errorf("invalid protobuf varint")
	}
	return v, n, nil
}

func readProtoTag(b []byte) (fieldNum uint32, wireType uint8, n int, err error) {
	tag, n, err := readProtoVarint(b)
	if err != nil {
		return 0, 0, 0, err
	}
	fn := tag >> 3
	if fn == 0 || fn > 536870911 {
		return 0, 0, 0, fmt.Errorf("invalid protobuf field number %d", fn)
	}
	return uint32(fn), uint8(tag & 0x07), n, nil
}

func readProtoBytes(b []byte) ([]byte, int, error) {
	length, n, err := readProtoVarint(b)
	if err != nil {
		return nil, 0, err
	}
	if length > uint64(len(b)-n) {
		return nil, 0, fmt.Errorf("protobuf length-delimited field exceeds buffer")
	}
	end := n + int(length)
	return b[n:end], end, nil
}

func skipProtoField(b []byte, wireType uint8) (int, error) {
	switch wireType {
	case 0: // varint
		_, n, err := readProtoVarint(b)
		return n, err
	case 1: // 64-bit
		if len(b) < 8 {
			return 0, fmt.Errorf("truncated 64-bit protobuf field")
		}
		return 8, nil
	case 2: // length-delimited
		_, n, err := readProtoBytes(b)
		return n, err
	case 5: // 32-bit
		if len(b) < 4 {
			return 0, fmt.Errorf("truncated 32-bit protobuf field")
		}
		return 4, nil
	default:
		return 0, fmt.Errorf("unsupported protobuf wire type %d", wireType)
	}
}

func sortedKeys(m map[string]decodedRouteObject) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
