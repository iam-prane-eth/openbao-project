package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"openbao-project/internal/config"
	"openbao-project/internal/metrics"
	"openbao-project/internal/networking"
	obs "openbao-project/internal/observability"
	"openbao-project/internal/openbao"
	v1alpha1 "openbao-project/pkg/apis/openbao-project/v1alpha1"

	vaultapi "github.com/hashicorp/vault/api"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
)

// NewReconciler outside a cluster: expect error or panic (InClusterConfig / dynamic.NewForConfig).
func TestNewReconciler_NoCluster(t *testing.T) {
	cfg := &config.Settings{
		OpenBaoURL:                  "https://openbao.example.com",
		OpenBaoToken:                "s.testtoken",
		VaultxAPIURL:                "https://vaultx-api.example.com",
		LogLevel:                    "info",
		IngressVIP:                  "10.0.0.1",
		OpenBaoService:              "openbao-svc",
		OpenBaoServiceNamespace:     "vks-openbao",
		IstioVersion:                "1.26.2",
		DestinationClusterName:      "dest-cluster",
		DestinationClusterNamespace: "dest-ns",
	}
	logger := zerolog.Nop()

	var gotErr error
	var panicked bool

	func() {
		defer func() {
			if r := recover(); r != nil {
				panicked = true
			}
		}()
		_, gotErr = NewReconciler(cfg, logger)
	}()

	if gotErr == nil && !panicked {
		t.Fatal("NewReconciler() expected an error or panic when no in-cluster config is available")
	}
}

// isNotFound: returns true only for Vault SDK 404 ResponseError.
func TestIsNotFound(t *testing.T) {
	notFound := &vaultapi.ResponseError{StatusCode: 404}
	forbidden := &vaultapi.ResponseError{StatusCode: 403}
	serverErr := &vaultapi.ResponseError{StatusCode: 500}
	plainErr := errors.New("some other error")

	assert.True(t, isNotFound(notFound), "404 ResponseError should be not-found")
	assert.False(t, isNotFound(forbidden), "403 ResponseError should not be not-found")
	assert.False(t, isNotFound(serverErr), "500 ResponseError should not be not-found")
	assert.False(t, isNotFound(plainErr), "plain error should not be not-found")
	assert.False(t, isNotFound(nil), "nil should not be not-found")
}

// getSafeUser: email local-part → lowercase, dots to hyphens.
func TestGetSafeUser(t *testing.T) {
	r := &ReconcilerService{}
	tests := []struct {
		input string
		want  string
	}{
		{"alice@example.com", "alice"},
		{"bob.smith@example.com", "bob-smith"},
		{"UPPER.CASE@domain.com", "upper-case"},
		{"no-domain", "no-domain"},
		{"first.last.name@foo.bar", "first-last-name"},
		{"user@", "user"},
		{"", ""},
	}
	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			got := r.getSafeUser(tc.input)
			if got != tc.want {
				t.Errorf("getSafeUser(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestMembershipPolicyDocument(t *testing.T) {
	if got := membershipPolicyDocument("path \"x\" { capabilities = [\"read\"] }\n"); got == emptyMembershipPolicy {
		t.Fatal("expected engine rules to be returned unchanged")
	}
	if got := membershipPolicyDocument(""); got != emptyMembershipPolicy {
		t.Fatalf("membershipPolicyDocument(\"\") = %q, want comment-only deny policy", got)
	}
	if got := membershipPolicyDocument(""); len(got) == 0 {
		t.Fatal("deny-only policy must be non-empty for OpenBao PutPolicy")
	}
}

// TestGenerateDefaultTransitPolicy verifies wildcard transit membership policy stanzas.
func TestGenerateDefaultTransitPolicy(t *testing.T) {
	got := generateDefaultTransitPolicy()

	wantPaths := []struct {
		path         string
		capabilities string
	}{
		{`path "transit/keys/*"`, `capabilities = ["create", "read", "update", "delete", "list"]`},
		{`path "transit/keys/+/config"`, `capabilities = ["update"]`},
		{`path "transit/keys/+/soft-delete"`, `capabilities = ["delete"]`},
		{`path "transit/keys/+/soft-delete-restore"`, `capabilities = ["update"]`},
		{`path "transit/keys/+/rotate"`, `capabilities = ["update"]`},
		{`path "transit/keys/+/trim"`, `capabilities = ["update"]`},
		{`path "transit/encrypt/*"`, `capabilities = ["update"]`},
		{`path "transit/decrypt/*"`, `capabilities = ["update"]`},
		{`path "transit/rewrap/*"`, `capabilities = ["update"]`},
		{`path "transit/datakey/plaintext/*"`, `capabilities = ["update"]`},
		{`path "transit/datakey/wrapped/*"`, `capabilities = ["update"]`},
		{`path "transit/sign/*"`, `capabilities = ["update"]`},
		{`path "transit/hmac/*"`, `capabilities = ["update"]`},
		{`path "transit/verify/*"`, `capabilities = ["update"]`},
		{`path "transit/export/+/*"`, `capabilities = ["read"]`},
		{`path "transit/export/+/*/*"`, `capabilities = ["read"]`},
	}

	for _, tc := range wantPaths {
		if !strings.Contains(got, tc.path) {
			t.Errorf("generateDefaultTransitPolicy() missing path stanza %q", tc.path)
			continue
		}
		idx := strings.Index(got, tc.path)
		rest := got[idx:]
		if end := strings.Index(rest, "}"); end != -1 {
			rest = rest[:end]
		}
		if !strings.Contains(rest, tc.capabilities) {
			t.Errorf("stanza %q: want capabilities %q in %q", tc.path, tc.capabilities, rest)
		}
	}
}

// TestGeneratePolicyRule verifies that the correct OpenBao KV v2 policy stanzas
// are generated for a given verb set. OpenBao KV v2 uses the following path
// prefixes, each with a different semantic:
//
//	<mount>/metadata    – "list"   (enumerate keys at mount root, LIST verb)
//	<mount>/metadata/* – "list"   (enumerate nested keys, LIST verb)
//	                     "read"   (version history/dropdown, READ verb)
//	                     "delete" (hard-delete all versions, DELETE verb)
//	<mount>/data/*     – create / read / update / delete  (soft-delete latest version)
//	<mount>/delete/*   – "update" (soft-delete specific versions, DELETE verb)
//	<mount>/undelete/* – "update" (restore specific versions, DELETE verb)
//	<mount>/destroy/*  – "update" (permanently destroy specific versions, DELETE verb)
//
// UPDATE verb intentionally does not grant metadata update capability.
// Only the stanzas required by the requested verbs are emitted; verbs not
// present in the CR must not appear in the output.
func TestGeneratePolicyRule(t *testing.T) {
	join := func(lines ...string) string { return strings.Join(lines, "\n") }

	tests := []struct {
		name       string
		mountPath  string
		verbs      []string
		wantExact  string   // full expected output (TrimSpace-compared)
		wantAbsent []string // substrings that must NOT appear in the output
	}{
		// ── All 5 verbs (CRUDL) ──────────────────────────────────────────────
		{
			name:      "CRUDL — all five verbs produce all stanzas including versioning paths",
			mountPath: "kv",
			verbs:     []string{"create", "read", "update", "delete", "list"},
			wantExact: join(
				`path "kv/metadata" {`,
				`  capabilities = ["list"]`,
				`}`,
				`path "kv/data/*" {`,
				`  capabilities = ["create","read","update","delete"]`,
				`}`,
				`path "kv/metadata/*" {`,
				`  capabilities = ["list","read","delete"]`,
				`}`,
				`path "kv/delete/*" {`,
				`  capabilities = ["update"]`,
				`}`,
				`path "kv/undelete/*" {`,
				`  capabilities = ["update"]`,
				`}`,
				`path "kv/destroy/*" {`,
				`  capabilities = ["update"]`,
				`}`,
			),
			wantAbsent: []string{`path "kv/*" {`},
		},
		// ── Partial verbs — test case 1: CR (create + read only) ─────────────
		{
			name:      "CR — create+read: data stanza + metadata read stanza, no list or delete stanzas",
			mountPath: "kv",
			verbs:     []string{"create", "read"},
			wantExact: join(
				`path "kv/data/*" {`,
				`  capabilities = ["create","read"]`,
				`}`,
				`path "kv/metadata/*" {`,
				`  capabilities = ["read"]`,
				`}`,
			),
			wantAbsent: []string{
				`path "kv/metadata" {`,
				`path "kv/*"`,
				`kv/delete/*`,
				`kv/undelete/*`,
				`kv/destroy/*`,
				`"update"`, `"delete"`, `"list"`,
			},
		},
		// ── Partial verbs — test case 2: CRUL (no delete) ────────────────────
		{
			name:      "CRUL — create+read+update+list: metadata list, data, and metadata list+read; no delete stanzas",
			mountPath: "kv",
			verbs:     []string{"create", "read", "update", "list"},
			wantExact: join(
				`path "kv/metadata" {`,
				`  capabilities = ["list"]`,
				`}`,
				`path "kv/data/*" {`,
				`  capabilities = ["create","read","update"]`,
				`}`,
				`path "kv/metadata/*" {`,
				`  capabilities = ["list","read"]`,
				`}`,
			),
			wantAbsent: []string{`path "kv/*" {`, `kv/delete/*`, `kv/undelete/*`, `kv/destroy/*`, `"delete"`},
		},
		// ── Single verb (read-only) ───────────────────────────────────────────
		{
			name:      "read-only — data stanza + metadata read stanza, no list or delete stanzas",
			mountPath: "kv",
			verbs:     []string{"read"},
			wantExact: join(
				`path "kv/data/*" {`,
				`  capabilities = ["read"]`,
				`}`,
				`path "kv/metadata/*" {`,
				`  capabilities = ["read"]`,
				`}`,
			),
			wantAbsent: []string{`path "kv/metadata" {`, `path "kv/*"`, `kv/delete/*`, `kv/undelete/*`, `kv/destroy/*`, `"list"`, `"create"`, `"update"`, `"delete"`},
		},
		// ── DELETE only ───────────────────────────────────────────────────────
		{
			name:      "delete-only — data delete + metadata delete + version-specific delete stanzas",
			mountPath: "kv",
			verbs:     []string{"delete"},
			wantExact: join(
				`path "kv/data/*" {`,
				`  capabilities = ["delete"]`,
				`}`,
				`path "kv/metadata/*" {`,
				`  capabilities = ["delete"]`,
				`}`,
				`path "kv/delete/*" {`,
				`  capabilities = ["update"]`,
				`}`,
				`path "kv/undelete/*" {`,
				`  capabilities = ["update"]`,
				`}`,
				`path "kv/destroy/*" {`,
				`  capabilities = ["update"]`,
				`}`,
			),
			wantAbsent: []string{`path "kv/metadata" {`, `path "kv/*"`, `"read"`, `"create"`, `"list"`},
		},
		// ── UPDATE only — does NOT touch metadata ─────────────────────────────
		{
			name:      "update-only — data update stanza only, no metadata stanza",
			mountPath: "kv",
			verbs:     []string{"update"},
			wantExact: join(
				`path "kv/data/*" {`,
				`  capabilities = ["update"]`,
				`}`,
			),
			wantAbsent: []string{`kv/metadata`, `kv/delete/*`, `kv/undelete/*`, `kv/destroy/*`, `"read"`, `"delete"`, `"list"`, `"create"`},
		},
		// ── Verb order is deterministic regardless of input order ─────────────
		{
			name:      "capabilities order is always create→read→update→delete regardless of input order",
			mountPath: "kv",
			verbs:     []string{"delete", "list", "update", "read", "create"},
			wantExact: join(
				`path "kv/metadata" {`,
				`  capabilities = ["list"]`,
				`}`,
				`path "kv/data/*" {`,
				`  capabilities = ["create","read","update","delete"]`,
				`}`,
				`path "kv/metadata/*" {`,
				`  capabilities = ["list","read","delete"]`,
				`}`,
				`path "kv/delete/*" {`,
				`  capabilities = ["update"]`,
				`}`,
				`path "kv/undelete/*" {`,
				`  capabilities = ["update"]`,
				`}`,
				`path "kv/destroy/*" {`,
				`  capabilities = ["update"]`,
				`}`,
			),
			wantAbsent: []string{`path "kv/*" {`},
		},
		// ── Uppercase verbs are normalised ────────────────────────────────────
		{
			name:      "uppercase verbs are lowercased before processing",
			mountPath: "kv",
			verbs:     []string{"CREATE", "LIST"},
			wantExact: join(
				`path "kv/metadata" {`,
				`  capabilities = ["list"]`,
				`}`,
				`path "kv/data/*" {`,
				`  capabilities = ["create"]`,
				`}`,
				`path "kv/metadata/*" {`,
				`  capabilities = ["list"]`,
				`}`,
			),
			wantAbsent: []string{`path "kv/*" {`, `kv/delete/*`, `"read"`, `"update"`, `"delete"`},
		},
		// ── LIST only ─────────────────────────────────────────────────────────
		{
			name:      "list-only — metadata and metadata/* list stanzas; no data path",
			mountPath: "kv",
			verbs:     []string{"list"},
			wantExact: join(
				`path "kv/metadata" {`,
				`  capabilities = ["list"]`,
				`}`,
				`path "kv/metadata/*" {`,
				`  capabilities = ["list"]`,
				`}`,
			),
			wantAbsent: []string{`path "kv/*" {`, `kv/data/*`, `"create"`, `"read"`, `"update"`, `"delete"`},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.TrimSpace(generatePolicyRule(tc.mountPath, tc.verbs))
			want := strings.TrimSpace(tc.wantExact)
			assert.Equal(t, want, got, "policy output mismatch")
			for _, absent := range tc.wantAbsent {
				assert.NotContains(t, got, absent,
					"verb %q must not appear in policy output", absent)
			}
		})
	}
}

// quoteList: comma-separated quoted lowercase verbs.
func TestQuoteList(t *testing.T) {
	tests := []struct {
		name  string
		input []string
		want  string
	}{
		{
			name:  "single lowercase item",
			input: []string{"read"},
			want:  `"read"`,
		},
		{
			name:  "uppercase is lowercased",
			input: []string{"READ"},
			want:  `"read"`,
		},
		{
			name:  "multiple items separated by commas",
			input: []string{"create", "update"},
			want:  `"create","update"`,
		},
		{
			name:  "empty list returns empty string",
			input: []string{},
			want:  "",
		},
		{
			name:  "five standard verbs",
			input: []string{"create", "read", "update", "delete", "list"},
			want:  `"create","read","update","delete","list"`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := quoteList(tc.input)
			if got != tc.want {
				t.Errorf("quoteList(%v) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

// isManagedPolicy: only *-policy suffix, excluding default/root.
func TestIsManagedPolicy(t *testing.T) {
	tests := []struct {
		policy string
		want   bool
	}{
		{"default", false},
		{"root", false},
		{"catalyst-policy", false},
		{"vaultx-secrets-read", false},
		{"vaultx-secrets-admin", false},
		{"vaultx-keys-read", false},
		{"vaultx-keys-admin", false},
		{"alice-policy", true},
		{"bob-smith-policy", true},
		{"my-user-policy", true},
		{"some-random-name", false},
		{"", false},
		{"policy", false},
		{"-policy", true},
	}
	for _, tc := range tests {
		t.Run(tc.policy, func(t *testing.T) {
			got := isManagedPolicy(tc.policy)
			if got != tc.want {
				t.Errorf("isManagedPolicy(%q) = %v, want %v", tc.policy, got, tc.want)
			}
		})
	}
}

// desiredKVEngines: KV path names from spec (deduped set).
func TestDesiredKVEngines(t *testing.T) {
	tests := []struct {
		name     string
		ns       *v1alpha1.OpenBaoNamespace
		wantLen  int
		wantKeys []string
	}{
		{
			name:     "empty spec still includes default transit-metadata",
			ns:       &v1alpha1.OpenBaoNamespace{},
			wantLen:  1,
			wantKeys: []string{"transit-metadata"},
		},
		{
			name: "single membership single path",
			ns: &v1alpha1.OpenBaoNamespace{
				Spec: v1alpha1.OpenBaoNamespaceSpec{
					Memberships: []v1alpha1.Membership{
						{
							Name: "alice",
							Engines: []v1alpha1.Engine{
								{Type: "kv", Paths: []v1alpha1.Path{{Name: "alice-secrets"}}},
							},
						},
					},
				},
			},
			wantLen:  2,
			wantKeys: []string{"alice-secrets", "transit-metadata"},
		},
		{
			name: "duplicate paths across memberships are deduplicated",
			ns: &v1alpha1.OpenBaoNamespace{
				Spec: v1alpha1.OpenBaoNamespaceSpec{
					Memberships: []v1alpha1.Membership{
						{Engines: []v1alpha1.Engine{{Paths: []v1alpha1.Path{{Name: "shared"}}}}},
						{Engines: []v1alpha1.Engine{{Paths: []v1alpha1.Path{{Name: "shared"}}}}},
					},
				},
			},
			wantLen:  2,
			wantKeys: []string{"shared", "transit-metadata"},
		},
		{
			name: "multiple distinct paths in one engine",
			ns: &v1alpha1.OpenBaoNamespace{
				Spec: v1alpha1.OpenBaoNamespaceSpec{
					Memberships: []v1alpha1.Membership{
						{Engines: []v1alpha1.Engine{{Paths: []v1alpha1.Path{{Name: "kv-a"}, {Name: "kv-b"}}}}},
					},
				},
			},
			wantLen:  3,
			wantKeys: []string{"kv-a", "kv-b", "transit-metadata"},
		},
		{
			name: "membership with no engines still includes default transit-metadata",
			ns: &v1alpha1.OpenBaoNamespace{
				Spec: v1alpha1.OpenBaoNamespaceSpec{
					Memberships: []v1alpha1.Membership{
						{Name: "alice"},
					},
				},
			},
			wantLen:  1,
			wantKeys: []string{"transit-metadata"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := desiredKVEngines(tc.ns)
			if len(got) != tc.wantLen {
				t.Errorf("desiredKVEngines() len = %d, want %d", len(got), tc.wantLen)
			}
			for _, key := range tc.wantKeys {
				if _, ok := got[key]; !ok {
					t.Errorf("desiredKVEngines() missing key %q", key)
				}
			}
		})
	}
}

// kvEnginesToDelete: actual mounts not in desired set.
func TestKVEnginesToDelete(t *testing.T) {
	tests := []struct {
		name         string
		actual       map[string]struct{}
		desired      map[string]struct{}
		wantLen      int
		wantContains []string
	}{
		{
			name:    "nothing to delete — all present in desired",
			actual:  map[string]struct{}{"a": {}, "b": {}},
			desired: map[string]struct{}{"a": {}, "b": {}},
			wantLen: 0,
		},
		{
			name:         "one orphan engine",
			actual:       map[string]struct{}{"a": {}, "b": {}, "c": {}},
			desired:      map[string]struct{}{"a": {}, "b": {}},
			wantLen:      1,
			wantContains: []string{"c"},
		},
		{
			name:         "all engines are orphaned",
			actual:       map[string]struct{}{"x": {}, "y": {}},
			desired:      map[string]struct{}{},
			wantLen:      2,
			wantContains: []string{"x", "y"},
		},
		{
			name:    "empty actual — nothing to delete",
			actual:  map[string]struct{}{},
			desired: map[string]struct{}{"a": {}},
			wantLen: 0,
		},
		{
			name:    "both empty",
			actual:  map[string]struct{}{},
			desired: map[string]struct{}{},
			wantLen: 0,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := kvEnginesToDelete(tc.actual, tc.desired)
			if len(got) != tc.wantLen {
				t.Errorf("kvEnginesToDelete() len = %d, want %d", len(got), tc.wantLen)
			}
			gotSet := make(map[string]struct{})
			for _, v := range got {
				gotSet[v] = struct{}{}
			}
			for _, want := range tc.wantContains {
				if _, ok := gotSet[want]; !ok {
					t.Errorf("kvEnginesToDelete() result %v is missing expected engine %q", got, want)
				}
			}
		})
	}
}

// testify mocks for OpenBaoVault, KV dashboard, KMS dashboard, Grafana RBAC, Prometheus (same package as tests).

type mockOpenBaoVault struct{ mock.Mock }

func (m *mockOpenBaoVault) CreateNamespace(ctx context.Context, name string) error {
	return m.Called(ctx, name).Error(0)
}
func (m *mockOpenBaoVault) DeleteNamespace(ctx context.Context, name string) error {
	return m.Called(ctx, name).Error(0)
}
func (m *mockOpenBaoVault) CleanupOIDCRoles(ctx context.Context, namespace string) {
	m.Called(ctx, namespace)
}
func (m *mockOpenBaoVault) CleanupPolicies(ctx context.Context, namespace string) {
	m.Called(ctx, namespace)
}
func (m *mockOpenBaoVault) ListKVMountPaths(ctx context.Context) (map[string]struct{}, error) {
	args := m.Called(ctx)
	var out map[string]struct{}
	if v := args.Get(0); v != nil {
		out = v.(map[string]struct{})
	}
	return out, args.Error(1)
}
func (m *mockOpenBaoVault) Unmount(ctx context.Context, engine string) error {
	return m.Called(ctx, engine).Error(0)
}
func (m *mockOpenBaoVault) EnableKVEngine(ctx context.Context, namespace, pathname string) error {
	return m.Called(ctx, namespace, pathname).Error(0)
}
func (m *mockOpenBaoVault) EnableTransitEngine(ctx context.Context, namespace string) error {
	return m.Called(ctx, namespace).Error(0)
}
func (m *mockOpenBaoVault) CreateTransitKey(ctx context.Context, namespace, keyName string, opts openbao.TransitKeyCreateOptions) error {
	return m.Called(ctx, namespace, keyName, opts).Error(0)
}
func (m *mockOpenBaoVault) UpdateTransitKeyConfig(ctx context.Context, namespace, keyName string, opts openbao.TransitKeyConfigOptions) error {
	return m.Called(ctx, namespace, keyName, opts).Error(0)
}
func (m *mockOpenBaoVault) ReadTransitKey(ctx context.Context, namespace, keyName string) (openbao.TransitKeyState, error) {
	args := m.Called(ctx, namespace, keyName)
	var out openbao.TransitKeyState
	if v := args.Get(0); v != nil {
		out = v.(openbao.TransitKeyState)
	}
	return out, args.Error(1)
}
func (m *mockOpenBaoVault) DeleteTransitKey(ctx context.Context, namespace, keyName string) error {
	return m.Called(ctx, namespace, keyName).Error(0)
}
func (m *mockOpenBaoVault) GetProvisionedTransitKeyNames(ctx context.Context, namespace string) (map[string]struct{}, error) {
	args := m.Called(ctx, namespace)
	var out map[string]struct{}
	if v := args.Get(0); v != nil {
		out = v.(map[string]struct{})
	}
	return out, args.Error(1)
}
func (m *mockOpenBaoVault) SetTransitKeyCreatedTimeLedger(ctx context.Context, namespace, keyName string) error {
	return m.Called(ctx, namespace, keyName).Error(0)
}
func (m *mockOpenBaoVault) RemoveProvisionedTransitKey(ctx context.Context, namespace, keyName string) error {
	return m.Called(ctx, namespace, keyName).Error(0)
}
func (m *mockOpenBaoVault) PutPolicy(ctx context.Context, namespace, policyName, policy string) error {
	// Soft-allow VaultX platform presets so every Reconcile test need not list them.
	// Explicit .On("PutPolicy", …, "vaultx-…") expectations still go through Called.
	if strings.HasPrefix(policyName, "vaultx-") {
		for _, ec := range m.ExpectedCalls {
			if ec.Method != "PutPolicy" || len(ec.Arguments) < 3 {
				continue
			}
			if name, ok := ec.Arguments[2].(string); ok && name == policyName {
				return m.Called(ctx, namespace, policyName, policy).Error(0)
			}
		}
		return nil
	}
	return m.Called(ctx, namespace, policyName, policy).Error(0)
}
func (m *mockOpenBaoVault) CreateOrphanPeriodicToken(ctx context.Context, namespace string, policies []string, period, displayName string) (string, error) {
	args := m.Called(ctx, namespace, policies, period, displayName)
	return args.String(0), args.Error(1)
}
func (m *mockOpenBaoVault) RevokeOrphanToken(ctx context.Context, namespace, token string) error {
	return m.Called(ctx, namespace, token).Error(0)
}
func (m *mockOpenBaoVault) EnableOIDC(ctx context.Context, namespace string) error {
	return m.Called(ctx, namespace).Error(0)
}
func (m *mockOpenBaoVault) ConfigureOIDC(ctx context.Context, namespace, user string) error {
	return m.Called(ctx, namespace, user).Error(0)
}
func (m *mockOpenBaoVault) CreateOIDCRole(ctx context.Context, namespace, user, baseURL string) error {
	return m.Called(ctx, namespace, user, baseURL).Error(0)
}

type mockObsDashboard struct{ mock.Mock }

func (m *mockObsDashboard) Dashboard(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) error {
	return m.Called(ctx, ob).Error(0)
}
func (m *mockObsDashboard) Cleanup(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) error {
	return m.Called(ctx, ob).Error(0)
}

type mockObsGrafanaRBAC struct{ mock.Mock }

func (m *mockObsGrafanaRBAC) GetGrafanaRBAC(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) (*obs.TCLGrafanaRBAC, error) {
	args := m.Called(ctx, ob)
	err := args.Error(1)
	if args.Get(0) == nil {
		return nil, err
	}
	return args.Get(0).(*obs.TCLGrafanaRBAC), err
}
func (m *mockObsGrafanaRBAC) DeleteRoleAndBinding(ctx context.Context, tcl *obs.TCLGrafanaRBAC, roleName string) error {
	return m.Called(ctx, tcl, roleName).Error(0)
}
func (m *mockObsGrafanaRBAC) CleanupBindingsNotInSpec(ctx context.Context, tcl *obs.TCLGrafanaRBAC, ob *v1alpha1.OpenBaoNamespace) error {
	return m.Called(ctx, tcl, ob).Error(0)
}
func (m *mockObsGrafanaRBAC) Reconcile(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) error {
	return m.Called(ctx, ob).Error(0)
}
func (m *mockObsGrafanaRBAC) GetOpenBaoRoleName(obName string) string {
	return fmt.Sprintf("vaultx-%s-role", obName)
}

type mockObsPrometheusRules struct{ mock.Mock }

func (m *mockObsPrometheusRules) Reconcile(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) error {
	return m.Called(ctx, ob).Error(0)
}
func (m *mockObsPrometheusRules) Cleanup(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) error {
	return m.Called(ctx, ob).Error(0)
}

type mockIstioRouting struct{ mock.Mock }

func (m *mockIstioRouting) Reconcile(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) (networking.IstioRoutingResult, error) {
	args := m.Called(ctx, ob)
	return args.Get(0).(networking.IstioRoutingResult), args.Error(1)
}

func (m *mockIstioRouting) Cleanup(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) error {
	return m.Called(ctx, ob).Error(0)
}

const testReconcileBaseURL = "https://openbao.test"

// test-only ReconcilerService wiring (production uses NewReconciler).
func newReconcilerService(
	logger zerolog.Logger,
	baseURL, ingressVIP string,
	vault openbao.OpenBaoVault,
	db obs.DashboardReconciler,
	kmsdb obs.DashboardReconciler,
	grafana obs.GrafanaRBACReconciler,
	prometheus obs.PrometheusRecordingRules,
) *ReconcilerService {
	return &ReconcilerService{
		logger:          logger,
		vault:           vault,
		baseURL:         baseURL,
		ingressVIP:      ingressVIP,
		db:              db,
		kmsdb:           kmsdb,
		grafanaRBAC:     grafana,
		prometheusRules: prometheus,
		metrics:         metrics.Noop(),
	}
}

// mockSetup: vault + observability mocks for table tests.
type mockSetup struct {
	vault   *mockOpenBaoVault
	dash    *mockObsDashboard
	kmsdb   *mockObsDashboard
	grafana *mockObsGrafanaRBAC
	prom    *mockObsPrometheusRules
}

func newSvc(ms *mockSetup) *ReconcilerService {
	if ms.prom == nil {
		ms.prom = &mockObsPrometheusRules{}
	}
	if ms.kmsdb == nil {
		ms.kmsdb = &mockObsDashboard{}
	}
	return newReconcilerService(zerolog.Nop(), testReconcileBaseURL, "10.0.0.1", ms.vault, ms.dash, ms.kmsdb, ms.grafana, ms.prom)
}

func testOpenBaoNS(name string, gen int64, memberships []v1alpha1.Membership, status v1alpha1.OpenBaoNamespaceStatus) *v1alpha1.OpenBaoNamespace {
	return &v1alpha1.OpenBaoNamespace{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default", Generation: gen},
		Spec:       v1alpha1.OpenBaoNamespaceSpec{Memberships: memberships},
		Status:     status,
	}
}

func oneMemberOnePath() []v1alpha1.Membership {
	return []v1alpha1.Membership{
		{
			Name: "alice@example.com",
			Engines: []v1alpha1.Engine{
				{Type: "kv", Paths: []v1alpha1.Path{{Name: "alice-kv"}}},
			},
		},
	}
}

func oneMemberEmptyEngines() []v1alpha1.Membership {
	return []v1alpha1.Membership{
		{Name: "alice@example.com", Type: "user", Engines: []v1alpha1.Engine{}},
	}
}

func oneMemberKVEmptyPaths() []v1alpha1.Membership {
	return []v1alpha1.Membership{
		{
			Name:    "alice@example.com",
			Type:    "user",
			Engines: []v1alpha1.Engine{{Type: "kv", Paths: []v1alpha1.Path{}}},
		},
	}
}

// vaultPrefix: CreateNamespace + cleanup + empty ListKVMountPaths + transit metadata read.
func expectVaultxPresets(v *mockOpenBaoVault, ctx context.Context, nsName string) {
	v.On("PutPolicy", ctx, nsName, vaultxSecretsReadPolicy, mock.Anything).Return(nil).Maybe()
	v.On("PutPolicy", ctx, nsName, vaultxSecretsAdminPolicy, mock.Anything).Return(nil).Maybe()
	v.On("PutPolicy", ctx, nsName, vaultxKeysReadPolicy, mock.Anything).Return(nil).Maybe()
	v.On("PutPolicy", ctx, nsName, vaultxKeysAdminPolicy, mock.Anything).Return(nil).Maybe()
}

func vaultPrefix(v *mockOpenBaoVault, ctx context.Context, nsName string) {
	v.On("CreateNamespace", ctx, nsName).Return(nil)
	v.On("CleanupOIDCRoles", ctx, nsName).Return()
	v.On("CleanupPolicies", ctx, nsName).Return()
	v.On("ListKVMountPaths", ctx).Return(map[string]struct{}{}, nil)
	v.On("GetProvisionedTransitKeyNames", ctx, nsName).Return(map[string]struct{}{}, nil)
	// Default transit mounts (always enabled, even without type: transit in CR).
	v.On("EnableKVEngine", ctx, nsName, "transit-metadata").Return(nil).Maybe()
	v.On("EnableTransitEngine", ctx, nsName).Return(nil).Maybe()
	expectVaultxPresets(v, ctx, nsName)
}

// vaultOneMember: alice@example.com + alice-kv happy path.
// Optional oidcBaseURL overrides CreateOIDCRole redirect origin (default: central testReconcileBaseURL).
func vaultOneMember(v *mockOpenBaoVault, ctx context.Context, nsName string, oidcBaseURL ...string) {
	oidcBase := testReconcileBaseURL
	if len(oidcBaseURL) > 0 {
		oidcBase = oidcBaseURL[0]
	}
	v.On("EnableKVEngine", ctx, nsName, "alice-kv").Return(nil)
	v.On("PutPolicy", ctx, nsName, "alice-policy", mock.Anything).Return(nil)
	v.On("EnableOIDC", ctx, nsName).Return(nil)
	v.On("ConfigureOIDC", ctx, nsName, "alice@example.com").Return(nil)
	v.On("CreateOIDCRole", ctx, nsName, "alice@example.com", oidcBase).Return(nil)
}

// defaultNoMemberMocks: no spec.memberships — both dashboards still created.
func defaultNoMemberMocks(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
	ms := &mockSetup{
		vault:   &mockOpenBaoVault{},
		dash:    &mockObsDashboard{},
		kmsdb:   &mockObsDashboard{},
		grafana: &mockObsGrafanaRBAC{},
	}
	vaultPrefix(ms.vault, ctx, ns.Name)
	ms.dash.On("Dashboard", ctx, ns).Return(nil)
	ms.kmsdb.On("Dashboard", ctx, ns).Return(nil)
	ms.grafana.On("GetGrafanaRBAC", ctx, ns).Return(nil, nil)
	ms.grafana.On("Reconcile", ctx, ns).Return(nil)
	ms.prom = &mockObsPrometheusRules{}
	ms.prom.On("Reconcile", ctx, ns).Return(nil).Maybe()
	return ms
}

// defaultOneMemberMocks: oneMemberOnePath() + KV Dashboard + KMS Dashboard + Grafana + Prometheus.
func defaultOneMemberMocks(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
	ms := &mockSetup{
		vault:   &mockOpenBaoVault{},
		dash:    &mockObsDashboard{},
		kmsdb:   &mockObsDashboard{},
		grafana: &mockObsGrafanaRBAC{},
	}
	vaultPrefix(ms.vault, ctx, ns.Name)
	vaultOneMember(ms.vault, ctx, ns.Name)
	ms.dash.On("Dashboard", ctx, ns).Return(nil)
	ms.kmsdb.On("Dashboard", ctx, ns).Return(nil)
	ms.grafana.On("GetGrafanaRBAC", ctx, ns).Return(nil, nil)
	ms.grafana.On("Reconcile", ctx, ns).Return(nil)
	ms.prom = &mockObsPrometheusRules{}
	ms.prom.On("Reconcile", ctx, ns).Return(nil).Maybe()
	return ms
}

// twoMembersTwoPaths: alice + bob, distinct KV paths.
func twoMembersTwoPaths() []v1alpha1.Membership {
	return []v1alpha1.Membership{
		{
			Name: "alice@example.com",
			Engines: []v1alpha1.Engine{
				{Type: "kv", Paths: []v1alpha1.Path{{Name: "alice-kv"}}},
			},
		},
		{
			Name: "bob@example.com",
			Engines: []v1alpha1.Engine{
				{Type: "kv", Paths: []v1alpha1.Path{{Name: "bob-kv"}}},
			},
		},
	}
}

// vaultTwoMembers: processMembership order (alice then bob).
func vaultTwoMembers(v *mockOpenBaoVault, ctx context.Context, nsName string) {
	v.On("EnableKVEngine", ctx, nsName, "alice-kv").Return(nil)
	v.On("PutPolicy", ctx, nsName, "alice-policy", mock.Anything).Return(nil)
	v.On("EnableOIDC", ctx, nsName).Return(nil)
	v.On("ConfigureOIDC", ctx, nsName, "alice@example.com").Return(nil)
	v.On("CreateOIDCRole", ctx, nsName, "alice@example.com", testReconcileBaseURL).Return(nil)

	v.On("EnableKVEngine", ctx, nsName, "bob-kv").Return(nil)
	v.On("PutPolicy", ctx, nsName, "bob-policy", mock.Anything).Return(nil)
	v.On("EnableOIDC", ctx, nsName).Return(nil)
	v.On("ConfigureOIDC", ctx, nsName, "bob@example.com").Return(nil)
	v.On("CreateOIDCRole", ctx, nsName, "bob@example.com", testReconcileBaseURL).Return(nil)
}

// defaultTwoMemberMocks: twoMembersTwoPaths() full reconcile mocks (kv engines only).
func defaultTwoMemberMocks(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
	ms := &mockSetup{
		vault:   &mockOpenBaoVault{},
		dash:    &mockObsDashboard{},
		kmsdb:   &mockObsDashboard{},
		grafana: &mockObsGrafanaRBAC{},
	}
	vaultPrefix(ms.vault, ctx, ns.Name)
	vaultTwoMembers(ms.vault, ctx, ns.Name)
	ms.dash.On("Dashboard", ctx, ns).Return(nil)
	ms.kmsdb.On("Dashboard", ctx, ns).Return(nil)
	ms.grafana.On("GetGrafanaRBAC", ctx, ns).Return(nil, nil)
	ms.grafana.On("Reconcile", ctx, ns).Return(nil)
	ms.prom = &mockObsPrometheusRules{}
	ms.prom.On("Reconcile", ctx, ns).Return(nil).Maybe()
	return ms
}

// defaultCleanupMocks: DeleteNamespace + KV dashboard + KMS dashboard + Prometheus + Grafana Get.
func defaultCleanupMocks(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
	ms := &mockSetup{
		vault:   &mockOpenBaoVault{},
		dash:    &mockObsDashboard{},
		kmsdb:   &mockObsDashboard{},
		grafana: &mockObsGrafanaRBAC{},
	}
	ms.vault.On("DeleteNamespace", ctx, ns.Name).Return(nil)
	ms.dash.On("Cleanup", ctx, ns).Return(nil)
	ms.kmsdb.On("Cleanup", ctx, ns).Return(nil)
	ms.prom = &mockObsPrometheusRules{}
	ms.prom.On("Cleanup", ctx, ns).Return(nil).Maybe()
	ms.grafana.On("GetGrafanaRBAC", ctx, ns).Return(nil, nil)
	return ms
}

// Reconcile: table-driven status/error and mock expectations.
func TestReconcilerService_Reconcile(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("boom")

	tests := []struct {
		name       string
		ns         *v1alpha1.OpenBaoNamespace
		setupMocks func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup
		wantStatus string
		wantErr    bool
		assertFn   func(t *testing.T, ms *mockSetup)
	}{
		{
			name: "success — already reconciled at current generation, no-op",
			ns: testOpenBaoNS("p1", 3, nil, v1alpha1.OpenBaoNamespaceStatus{
				ObservedGeneration: 3, Status: "Success",
			}),
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				return &mockSetup{
					vault:   &mockOpenBaoVault{},
					dash:    &mockObsDashboard{},
					grafana: &mockObsGrafanaRBAC{},
				}
			},
			wantStatus: "Success",
			assertFn: func(t *testing.T, ms *mockSetup) {
				ms.vault.AssertNotCalled(t, "CreateNamespace")
			},
		},
		{
			name: "error — CreateNamespace fails before cleanup",
			ns:   testOpenBaoNS("p2", 1, nil, v1alpha1.OpenBaoNamespaceStatus{}),
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := &mockSetup{
					vault:   &mockOpenBaoVault{},
					dash:    &mockObsDashboard{},
					grafana: &mockObsGrafanaRBAC{},
				}
				ms.vault.On("CreateNamespace", ctx, ns.Name).Return(boom)
				return ms
			},
			wantStatus: "Failed",
			wantErr:    true,
			assertFn: func(t *testing.T, ms *mockSetup) {
				ms.vault.AssertNotCalled(t, "CleanupOIDCRoles")
				ms.dash.AssertNotCalled(t, "Cleanup")
			},
		},
		{
			name: "success — ListKVMountPaths error is silently ignored",
			ns:   testOpenBaoNS("p3", 1, nil, v1alpha1.OpenBaoNamespaceStatus{}),
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultNoMemberMocks(ctx, ns)
				ms.vault = &mockOpenBaoVault{}
				ms.vault.On("CreateNamespace", ctx, ns.Name).Return(nil)
				ms.vault.On("CleanupOIDCRoles", ctx, ns.Name).Return()
				ms.vault.On("CleanupPolicies", ctx, ns.Name).Return()
				ms.vault.On("ListKVMountPaths", ctx).Return(nil, boom)
				ms.vault.On("GetProvisionedTransitKeyNames", ctx, ns.Name).Return(map[string]struct{}{}, nil)
				expectVaultxPresets(ms.vault, ctx, ns.Name)
				return ms
			},
			wantStatus: "Success",
		},
		{
			name: "success — Unmount error is silently ignored",
			ns:   testOpenBaoNS("p12", 1, nil, v1alpha1.OpenBaoNamespaceStatus{}),
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultNoMemberMocks(ctx, ns)
				ms.vault = &mockOpenBaoVault{}
				ms.vault.On("CreateNamespace", ctx, ns.Name).Return(nil)
				ms.vault.On("CleanupOIDCRoles", ctx, ns.Name).Return()
				ms.vault.On("CleanupPolicies", ctx, ns.Name).Return()
				ms.vault.On("ListKVMountPaths", ctx).Return(map[string]struct{}{"orphan": {}}, nil)
				ms.vault.On("Unmount", ctx, "orphan").Return(boom)
				ms.vault.On("GetProvisionedTransitKeyNames", ctx, ns.Name).Return(map[string]struct{}{}, nil)
				expectVaultxPresets(ms.vault, ctx, ns.Name)
				return ms
			},
			wantStatus: "Success",
		},
		{
			name: "success — no memberships",
			ns:   testOpenBaoNS("p7", 1, nil, v1alpha1.OpenBaoNamespaceStatus{}),
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				return defaultNoMemberMocks(ctx, ns)
			},
			wantStatus: "Success",
		},
		{
			name: "success — no memberships but rbac exists, DeleteRoleAndBinding called",
			ns:   testOpenBaoNS("p7b", 1, nil, v1alpha1.OpenBaoNamespaceStatus{}),
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultNoMemberMocks(ctx, ns)
				rbac := &obs.TCLGrafanaRBAC{}
				ms.grafana = &mockObsGrafanaRBAC{}
				ms.grafana.On("GetGrafanaRBAC", ctx, ns).Return(rbac, nil)
				ms.grafana.On("DeleteRoleAndBinding", ctx, rbac, "vaultx-"+ns.Name+"-role").Return(nil)
				ms.grafana.On("Reconcile", ctx, ns).Return(nil)
				return ms
			},
			wantStatus: "Success",
		},
		{
			name: "error — KV Dashboard fails (no memberships)",
			ns:   testOpenBaoNS("p4", 1, nil, v1alpha1.OpenBaoNamespaceStatus{}),
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultNoMemberMocks(ctx, ns)
				ms.dash = &mockObsDashboard{}
				ms.dash.On("Dashboard", ctx, ns).Return(boom)
				// db.Dashboard fails before kmsdb is reached.
				ms.kmsdb = &mockObsDashboard{}
				ms.grafana = &mockObsGrafanaRBAC{}
				return ms
			},
			wantStatus: "Failed",
			wantErr:    true,
			assertFn: func(t *testing.T, ms *mockSetup) {
				ms.grafana.AssertNotCalled(t, "GetGrafanaRBAC")
				ms.kmsdb.AssertNotCalled(t, "Dashboard")
			},
		},
		{
			name: "error — GetGrafanaRBAC fails",
			ns:   testOpenBaoNS("p5", 1, nil, v1alpha1.OpenBaoNamespaceStatus{}),
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultNoMemberMocks(ctx, ns)
				ms.grafana = &mockObsGrafanaRBAC{}
				ms.grafana.On("GetGrafanaRBAC", ctx, ns).Return(nil, boom)
				return ms
			},
			wantStatus: "Failed",
			wantErr:    true,
			assertFn: func(t *testing.T, ms *mockSetup) {
				ms.grafana.AssertNotCalled(t, "Reconcile")
			},
		},
		{
			name: "error — GrafanaRBAC Reconcile fails",
			ns:   testOpenBaoNS("p6", 1, nil, v1alpha1.OpenBaoNamespaceStatus{}),
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultNoMemberMocks(ctx, ns)
				ms.grafana = &mockObsGrafanaRBAC{}
				ms.grafana.On("GetGrafanaRBAC", ctx, ns).Return(nil, nil)
				ms.grafana.On("Reconcile", ctx, ns).Return(boom)
				return ms
			},
			wantStatus: "Failed",
			wantErr:    true,
		},
		{
			name: "error — Prometheus recording rules Reconcile fails",
			ns:   testOpenBaoNS("p-prom", 1, nil, v1alpha1.OpenBaoNamespaceStatus{}),
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultNoMemberMocks(ctx, ns)
				ms.prom = &mockObsPrometheusRules{}
				ms.prom.On("Reconcile", ctx, ns).Return(boom)
				return ms
			},
			wantStatus: "Failed",
			wantErr:    true,
		},
		{
			name: "error — DeleteRoleAndBinding fails (no memberships, existing rbac)",
			ns:   testOpenBaoNS("p18", 1, nil, v1alpha1.OpenBaoNamespaceStatus{}),
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultNoMemberMocks(ctx, ns)
				rbac := &obs.TCLGrafanaRBAC{}
				ms.grafana = &mockObsGrafanaRBAC{}
				ms.grafana.On("GetGrafanaRBAC", ctx, ns).Return(rbac, nil)
				ms.grafana.On("DeleteRoleAndBinding", ctx, rbac, "vaultx-"+ns.Name+"-role").Return(boom)
				return ms
			},
			wantStatus: "Failed",
			wantErr:    true,
			assertFn: func(t *testing.T, ms *mockSetup) {
				ms.grafana.AssertNotCalled(t, "Reconcile")
			},
		},
		{
			name: "success — one membership, full path",
			ns:   testOpenBaoNS("p10", 1, oneMemberOnePath(), v1alpha1.OpenBaoNamespaceStatus{}),
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				return defaultOneMemberMocks(ctx, ns)
			},
			wantStatus: "Success",
		},
		{
			name: "success — rbac exists with memberships, CleanupBindingsNotInSpec called",
			ns:   testOpenBaoNS("p11", 1, oneMemberOnePath(), v1alpha1.OpenBaoNamespaceStatus{}),
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultOneMemberMocks(ctx, ns)
				rbac := &obs.TCLGrafanaRBAC{}
				ms.grafana = &mockObsGrafanaRBAC{}
				ms.grafana.On("GetGrafanaRBAC", ctx, ns).Return(rbac, nil)
				ms.grafana.On("CleanupBindingsNotInSpec", ctx, rbac, ns).Return(nil)
				ms.grafana.On("Reconcile", ctx, ns).Return(nil)
				return ms
			},
			wantStatus: "Success",
		},
		{
			name: "error — Dashboard fails with memberships",
			ns:   testOpenBaoNS("p9", 1, oneMemberOnePath(), v1alpha1.OpenBaoNamespaceStatus{}),
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultOneMemberMocks(ctx, ns)
				ms.dash = &mockObsDashboard{}
				ms.dash.On("Dashboard", ctx, ns).Return(boom)
				// db.Dashboard fails before kmsdb is reached.
				ms.kmsdb = &mockObsDashboard{}
				ms.grafana = &mockObsGrafanaRBAC{}
				return ms
			},
			wantStatus: "Failed",
			wantErr:    true,
			assertFn: func(t *testing.T, ms *mockSetup) {
				ms.grafana.AssertNotCalled(t, "GetGrafanaRBAC")
				ms.kmsdb.AssertNotCalled(t, "Dashboard")
			},
		},
		{
			name: "error — CleanupBindingsNotInSpec fails",
			ns:   testOpenBaoNS("p17", 1, oneMemberOnePath(), v1alpha1.OpenBaoNamespaceStatus{}),
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultOneMemberMocks(ctx, ns)
				rbac := &obs.TCLGrafanaRBAC{}
				ms.grafana = &mockObsGrafanaRBAC{}
				ms.grafana.On("GetGrafanaRBAC", ctx, ns).Return(rbac, nil)
				ms.grafana.On("CleanupBindingsNotInSpec", ctx, rbac, ns).Return(boom)
				return ms
			},
			wantStatus: "Failed",
			wantErr:    true,
			assertFn: func(t *testing.T, ms *mockSetup) {
				ms.grafana.AssertNotCalled(t, "Reconcile")
			},
		},
		{
			name: "failed membership — EnableKVEngine error; reconcile continues",
			ns:   testOpenBaoNS("p8", 1, oneMemberOnePath(), v1alpha1.OpenBaoNamespaceStatus{}),
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultOneMemberMocks(ctx, ns)
				ms.vault = &mockOpenBaoVault{}
				vaultPrefix(ms.vault, ctx, ns.Name)
				ms.vault.On("EnableKVEngine", ctx, ns.Name, "alice-kv").Return(boom)
				ms.vault.On("PutPolicy", ctx, ns.Name, "alice-policy", emptyMembershipPolicy).Return(nil)
				ms.vault.On("EnableOIDC", ctx, ns.Name).Return(nil)
				ms.vault.On("ConfigureOIDC", ctx, ns.Name, "alice@example.com").Return(nil)
				ms.vault.On("CreateOIDCRole", ctx, ns.Name, "alice@example.com", testReconcileBaseURL).Return(nil)
				return ms
			},
			wantStatus: "Failed",
		},
		{
			name: "failed membership — PutPolicy error; reconcile continues",
			ns:   testOpenBaoNS("p13", 1, oneMemberOnePath(), v1alpha1.OpenBaoNamespaceStatus{}),
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultOneMemberMocks(ctx, ns)
				ms.vault = &mockOpenBaoVault{}
				vaultPrefix(ms.vault, ctx, ns.Name)
				ms.vault.On("EnableKVEngine", ctx, ns.Name, "alice-kv").Return(nil)
				ms.vault.On("PutPolicy", ctx, ns.Name, "alice-policy", mock.Anything).Return(boom)
				return ms
			},
			wantStatus: "Failed",
		},
		{
			name: "failed membership — EnableOIDC error; reconcile continues",
			ns:   testOpenBaoNS("p14", 1, oneMemberOnePath(), v1alpha1.OpenBaoNamespaceStatus{}),
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultOneMemberMocks(ctx, ns)
				ms.vault = &mockOpenBaoVault{}
				vaultPrefix(ms.vault, ctx, ns.Name)
				ms.vault.On("EnableKVEngine", ctx, ns.Name, "alice-kv").Return(nil)
				ms.vault.On("PutPolicy", ctx, ns.Name, "alice-policy", mock.Anything).Return(nil)
				ms.vault.On("EnableOIDC", ctx, ns.Name).Return(boom)
				return ms
			},
			wantStatus: "Failed",
		},
		{
			name: "failed membership — ConfigureOIDC error; reconcile continues",
			ns:   testOpenBaoNS("p15", 1, oneMemberOnePath(), v1alpha1.OpenBaoNamespaceStatus{}),
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultOneMemberMocks(ctx, ns)
				ms.vault = &mockOpenBaoVault{}
				vaultPrefix(ms.vault, ctx, ns.Name)
				ms.vault.On("EnableKVEngine", ctx, ns.Name, "alice-kv").Return(nil)
				ms.vault.On("PutPolicy", ctx, ns.Name, "alice-policy", mock.Anything).Return(nil)
				ms.vault.On("EnableOIDC", ctx, ns.Name).Return(nil)
				ms.vault.On("ConfigureOIDC", ctx, ns.Name, "alice@example.com").Return(boom)
				return ms
			},
			wantStatus: "Failed",
		},
		{
			name: "failed membership — CreateOIDCRole error; reconcile continues",
			ns:   testOpenBaoNS("p16", 1, oneMemberOnePath(), v1alpha1.OpenBaoNamespaceStatus{}),
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultOneMemberMocks(ctx, ns)
				ms.vault = &mockOpenBaoVault{}
				vaultPrefix(ms.vault, ctx, ns.Name)
				ms.vault.On("EnableKVEngine", ctx, ns.Name, "alice-kv").Return(nil)
				ms.vault.On("PutPolicy", ctx, ns.Name, "alice-policy", mock.Anything).Return(nil)
				ms.vault.On("EnableOIDC", ctx, ns.Name).Return(nil)
				ms.vault.On("ConfigureOIDC", ctx, ns.Name, "alice@example.com").Return(nil)
				ms.vault.On("CreateOIDCRole", ctx, ns.Name, "alice@example.com", testReconcileBaseURL).Return(boom)
				return ms
			},
			wantStatus: "Failed",
		},
		{
			name: "success — nil Verbs on path defaults to full CRUD set",
			ns: testOpenBaoNS("p19", 1, []v1alpha1.Membership{
				{Name: "alice@example.com", Engines: []v1alpha1.Engine{{Type: "kv", Paths: []v1alpha1.Path{{Name: "alice-kv"}}}}},
			}, v1alpha1.OpenBaoNamespaceStatus{}),
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultOneMemberMocks(ctx, ns)
				ms.vault = &mockOpenBaoVault{}
				vaultPrefix(ms.vault, ctx, ns.Name)
				ms.vault.On("EnableKVEngine", ctx, ns.Name, "alice-kv").Return(nil)
				ms.vault.On("PutPolicy", ctx, ns.Name, "alice-policy", mock.MatchedBy(func(s string) bool {
					for _, verb := range []string{"create", "read", "update", "delete", "list"} {
						if !strings.Contains(s, `"`+verb+`"`) {
							return false
						}
					}
					return true
				})).Return(nil)
				ms.vault.On("EnableOIDC", ctx, ns.Name).Return(nil)
				ms.vault.On("ConfigureOIDC", ctx, ns.Name, "alice@example.com").Return(nil)
				ms.vault.On("CreateOIDCRole", ctx, ns.Name, "alice@example.com", testReconcileBaseURL).Return(nil)
				return ms
			},
			wantStatus: "Success",
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ms := tc.setupMocks(ctx, tc.ns)
			svc := newSvc(ms)
			st, err := svc.Reconcile(ctx, tc.ns)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, tc.wantStatus, st.Status)
			skipped := tc.ns.Status.ObservedGeneration == tc.ns.Generation && tc.ns.Status.Status == "Success"
			if tc.wantStatus == "Success" && !skipped {
				assert.Equal(t, tc.ns.Generation, st.ObservedGeneration)
			}
			ms.vault.AssertExpectations(t)
			ms.dash.AssertExpectations(t)
			ms.grafana.AssertExpectations(t)
			if ms.prom != nil {
				ms.prom.AssertExpectations(t)
			}
			if tc.assertFn != nil {
				tc.assertFn(t, ms)
			}
		})
	}
}

// Second Reconcile with Success + observedGeneration: no vault/dashboard/grafana/prometheus calls.
func TestReconcile_Idempotent_SecondCallNoOpsWhenStatusApplied(t *testing.T) {
	ctx := context.Background()
	ns := testOpenBaoNS("idemp-ns", 7, oneMemberOnePath(), v1alpha1.OpenBaoNamespaceStatus{})
	ms1 := defaultOneMemberMocks(ctx, ns)
	st, err := newSvc(ms1).Reconcile(ctx, ns)
	assert.NoError(t, err)
	assert.Equal(t, "Success", st.Status)
	ns.Status = st

	ms2 := &mockSetup{
		vault:   &mockOpenBaoVault{},
		dash:    &mockObsDashboard{},
		grafana: &mockObsGrafanaRBAC{},
	}
	_, err = newSvc(ms2).Reconcile(ctx, ns)
	assert.NoError(t, err)

	ms2.vault.AssertNotCalled(t, "CreateNamespace")
	ms2.vault.AssertNotCalled(t, "EnableKVEngine")
	ms2.vault.AssertNotCalled(t, "PutPolicy")
	ms2.dash.AssertNotCalled(t, "Dashboard")
	ms2.kmsdb.AssertNotCalled(t, "Dashboard")
	ms2.kmsdb.AssertNotCalled(t, "Cleanup")
	ms2.grafana.AssertNotCalled(t, "GetGrafanaRBAC")
	ms2.grafana.AssertNotCalled(t, "Reconcile")
	ms2.prom.AssertNotCalled(t, "Reconcile")
}

// Two memberships: distinct KV/OIDC outcomes and statuses.
func TestReconcile_MultipleMembers(t *testing.T) {
	ctx := context.Background()
	ns := testOpenBaoNS("multi-ns", 1, twoMembersTwoPaths(), v1alpha1.OpenBaoNamespaceStatus{})
	ms := defaultTwoMemberMocks(ctx, ns)
	st, err := newSvc(ms).Reconcile(ctx, ns)
	assert.NoError(t, err)
	assert.Equal(t, "Success", st.Status)
	assert.Len(t, st.Memberships, 2)

	byName := make(map[string]v1alpha1.MembershipStatus)
	for _, m := range st.Memberships {
		byName[m.Name] = m
	}
	alice, ok := byName["alice@example.com"]
	assert.True(t, ok, "alice membership status")
	assert.Equal(t, "Success", alice.Status)
	assert.Equal(t, "alice", alice.OIDCRoleName)

	bob, ok := byName["bob@example.com"]
	assert.True(t, ok, "bob membership status")
	assert.Equal(t, "Success", bob.Status)
	assert.Equal(t, "bob", bob.OIDCRoleName)

	ms.vault.AssertExpectations(t)
	ms.dash.AssertExpectations(t)
	ms.grafana.AssertExpectations(t)
	ms.prom.AssertExpectations(t)
}

// hasEngineType helper tests.
func TestHasEngineType(t *testing.T) {
	tests := []struct {
		name       string
		ns         *v1alpha1.OpenBaoNamespace
		engineType string
		want       bool
	}{
		{
			name:       "no memberships → false",
			ns:         &v1alpha1.OpenBaoNamespace{},
			engineType: "kv",
			want:       false,
		},
		{
			name: "kv engine present → true for kv",
			ns: &v1alpha1.OpenBaoNamespace{Spec: v1alpha1.OpenBaoNamespaceSpec{
				Memberships: []v1alpha1.Membership{
					{Engines: []v1alpha1.Engine{{Type: "kv"}}},
				},
			}},
			engineType: "kv",
			want:       true,
		},
		{
			name: "kv engine present → false for transit",
			ns: &v1alpha1.OpenBaoNamespace{Spec: v1alpha1.OpenBaoNamespaceSpec{
				Memberships: []v1alpha1.Membership{
					{Engines: []v1alpha1.Engine{{Type: "kv"}}},
				},
			}},
			engineType: "transit",
			want:       false,
		},
		{
			name: "transit engine present → true for transit",
			ns: &v1alpha1.OpenBaoNamespace{Spec: v1alpha1.OpenBaoNamespaceSpec{
				Memberships: []v1alpha1.Membership{
					{Engines: []v1alpha1.Engine{{Type: "transit"}}},
				},
			}},
			engineType: "transit",
			want:       true,
		},
		{
			name: "mixed kv+transit → true for both",
			ns: &v1alpha1.OpenBaoNamespace{Spec: v1alpha1.OpenBaoNamespaceSpec{
				Memberships: []v1alpha1.Membership{
					{Engines: []v1alpha1.Engine{{Type: "kv"}, {Type: "transit"}}},
				},
			}},
			engineType: "transit",
			want:       true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := hasEngineType(tc.ns, tc.engineType)
			assert.Equal(t, tc.want, got)
		})
	}
}

// oneMemberTransitPath returns a membership with a transit engine (no kv).
func oneMemberTransitPath() []v1alpha1.Membership {
	return []v1alpha1.Membership{
		{
			Name: "alice@example.com",
			Engines: []v1alpha1.Engine{
				{Type: "transit", Keys: []v1alpha1.TransitKey{{Name: "my-key"}}},
			},
		},
	}
}

// oneMemberTransitEmptyKeys — transit engine with keys: [] (policy + KMS dashboard, no key create).
func oneMemberTransitEmptyKeys() []v1alpha1.Membership {
	return []v1alpha1.Membership{
		{
			Name:    "alice@example.com",
			Type:    "user",
			Engines: []v1alpha1.Engine{{Type: "transit", Keys: []v1alpha1.TransitKey{}}},
		},
	}
}

// oneMemberKVAndTransit — both engines (KV path + transit key).
func oneMemberKVAndTransit() []v1alpha1.Membership {
	return []v1alpha1.Membership{
		{
			Name: "alice@example.com",
			Engines: []v1alpha1.Engine{
				{Type: "kv", Paths: []v1alpha1.Path{{Name: "alice-kv"}}},
				{Type: "transit", Keys: []v1alpha1.TransitKey{{Name: "my-key"}}},
			},
		},
	}
}

// defaultTransitMocks: transit-only engine → kmsdb.Dashboard called, db.Cleanup called.
func defaultTransitMocks(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
	ms := &mockSetup{
		vault:   &mockOpenBaoVault{},
		dash:    &mockObsDashboard{},
		kmsdb:   &mockObsDashboard{},
		grafana: &mockObsGrafanaRBAC{},
	}
	// vault prefix — no user kv engine, but transit reconciler creates the internal ledger mount.
	ms.vault.On("CreateNamespace", ctx, ns.Name).Return(nil)
	ms.vault.On("CleanupOIDCRoles", ctx, ns.Name).Return()
	ms.vault.On("CleanupPolicies", ctx, ns.Name).Return()
	ms.vault.On("ListKVMountPaths", ctx).Return(map[string]struct{}{}, nil)
	ms.vault.On("GetProvisionedTransitKeyNames", ctx, ns.Name).Return(map[string]struct{}{}, nil)
	// transit reconciler always enables the internal transit-metadata ledger KV mount
	ms.vault.On("EnableKVEngine", ctx, ns.Name, "transit-metadata").Return(nil).Maybe()
	// transit membership — engine generates a policy, so PutPolicy + OIDC steps run
	ms.vault.On("EnableTransitEngine", ctx, ns.Name).Return(nil).Maybe()
	ms.vault.On("ReadTransitKey", ctx, ns.Name, "my-key").Return(openbao.TransitKeyState{}, nil).Maybe()
	ms.vault.On("CreateTransitKey", ctx, ns.Name, "my-key", mock.Anything).Return(nil).Maybe()
	ms.vault.On("UpdateTransitKeyConfig", ctx, ns.Name, "my-key", mock.Anything).Return(nil).Maybe()
	ms.vault.On("SetTransitKeyCreatedTimeLedger", ctx, ns.Name, "my-key").Return(nil).Maybe()
	ms.vault.On("PutPolicy", ctx, ns.Name, "alice-policy", mock.Anything).Return(nil).Maybe()
	ms.vault.On("EnableOIDC", ctx, ns.Name).Return(nil).Maybe()
	ms.vault.On("ConfigureOIDC", ctx, ns.Name, "alice@example.com").Return(nil).Maybe()
	ms.vault.On("CreateOIDCRole", ctx, ns.Name, "alice@example.com", testReconcileBaseURL).Return(nil).Maybe()
	// no kv engine still creates both dashboards
	ms.dash.On("Dashboard", ctx, ns).Return(nil)
	ms.kmsdb.On("Dashboard", ctx, ns).Return(nil)
	ms.grafana.On("GetGrafanaRBAC", ctx, ns).Return(nil, nil)
	ms.grafana.On("Reconcile", ctx, ns).Return(nil)
	ms.prom = &mockObsPrometheusRules{}
	ms.prom.On("Reconcile", ctx, ns).Return(nil).Maybe()
	return ms
}

func emptyMembershipMocks(ctx context.Context, ns *v1alpha1.OpenBaoNamespace, kvDashboard bool) *mockSetup {
	ms := &mockSetup{
		vault:   &mockOpenBaoVault{},
		dash:    &mockObsDashboard{},
		kmsdb:   &mockObsDashboard{},
		grafana: &mockObsGrafanaRBAC{},
	}
	vaultPrefix(ms.vault, ctx, ns.Name)
	ms.vault.On("PutPolicy", ctx, ns.Name, "alice-policy", emptyMembershipPolicy).Return(nil)
	ms.vault.On("EnableOIDC", ctx, ns.Name).Return(nil)
	ms.vault.On("ConfigureOIDC", ctx, ns.Name, "alice@example.com").Return(nil)
	ms.vault.On("CreateOIDCRole", ctx, ns.Name, "alice@example.com", testReconcileBaseURL).Return(nil)
	_ = kvDashboard // both dashboards always created
	ms.dash.On("Dashboard", ctx, ns).Return(nil)
	ms.kmsdb.On("Dashboard", ctx, ns).Return(nil)
	ms.grafana.On("GetGrafanaRBAC", ctx, ns).Return(nil, nil)
	ms.grafana.On("Reconcile", ctx, ns).Return(nil)
	ms.prom = &mockObsPrometheusRules{}
	ms.prom.On("Reconcile", ctx, ns).Return(nil).Maybe()
	return ms
}

// engines: [] writes an empty deny policy so OIDC login succeeds with no capabilities.
func TestReconcile_EmptyEnginesCreatesEmptyPolicy(t *testing.T) {
	ctx := context.Background()
	ns := testOpenBaoNS("empty-engines", 1, oneMemberEmptyEngines(), v1alpha1.OpenBaoNamespaceStatus{})
	ms := emptyMembershipMocks(ctx, ns, false)

	st, err := newSvc(ms).Reconcile(ctx, ns)
	assert.NoError(t, err)
	assert.Equal(t, "Success", st.Status)
	ms.vault.AssertCalled(t, "PutPolicy", ctx, ns.Name, "alice-policy", emptyMembershipPolicy)
	ms.vault.AssertCalled(t, "EnableKVEngine", ctx, ns.Name, "transit-metadata")
	ms.vault.AssertCalled(t, "EnableTransitEngine", ctx, ns.Name)
}

// kv engine with paths: [] also writes an empty deny policy.
func TestReconcile_KVEmptyPathsCreatesEmptyPolicy(t *testing.T) {
	ctx := context.Background()
	ns := testOpenBaoNS("kv-empty-paths", 1, oneMemberKVEmptyPaths(), v1alpha1.OpenBaoNamespaceStatus{})
	ms := emptyMembershipMocks(ctx, ns, true)

	st, err := newSvc(ms).Reconcile(ctx, ns)
	assert.NoError(t, err)
	assert.Equal(t, "Success", st.Status)
	ms.vault.AssertCalled(t, "PutPolicy", ctx, ns.Name, "alice-policy", emptyMembershipPolicy)
	ms.vault.AssertCalled(t, "EnableKVEngine", ctx, ns.Name, "transit-metadata")
	ms.vault.AssertCalled(t, "EnableTransitEngine", ctx, ns.Name)
	ms.dash.AssertCalled(t, "Dashboard", ctx, ns)
}

// Both dashboards are always created (even transit-only / empty engines).
func TestReconcile_TransitEngine_KMSDashboardCalled(t *testing.T) {
	ctx := context.Background()
	ns := testOpenBaoNS("transit-ns", 1, oneMemberTransitPath(), v1alpha1.OpenBaoNamespaceStatus{})
	ms := defaultTransitMocks(ctx, ns)

	st, err := newSvc(ms).Reconcile(ctx, ns)
	assert.NoError(t, err)
	assert.Equal(t, "Success", st.Status)
	ms.dash.AssertCalled(t, "Dashboard", ctx, ns)
	ms.kmsdb.AssertCalled(t, "Dashboard", ctx, ns)
	ms.dash.AssertNotCalled(t, "Cleanup")
	ms.kmsdb.AssertNotCalled(t, "Cleanup")
}

// Both kv + transit → KV dashboard and KMS dashboard created; policy has both; key + mount provisioned.
func TestReconcile_KVAndTransit_BothDashboards(t *testing.T) {
	ctx := context.Background()
	ns := testOpenBaoNS("kv-transit-ns", 1, oneMemberKVAndTransit(), v1alpha1.OpenBaoNamespaceStatus{})
	ms := &mockSetup{
		vault:   &mockOpenBaoVault{},
		dash:    &mockObsDashboard{},
		kmsdb:   &mockObsDashboard{},
		grafana: &mockObsGrafanaRBAC{},
	}
	vaultPrefix(ms.vault, ctx, ns.Name)
	ms.vault.On("EnableKVEngine", ctx, ns.Name, "alice-kv").Return(nil)
	ms.vault.On("EnableKVEngine", ctx, ns.Name, "transit-metadata").Return(nil)
	ms.vault.On("EnableTransitEngine", ctx, ns.Name).Return(nil)
	ms.vault.On("ReadTransitKey", ctx, ns.Name, "my-key").Return(openbao.TransitKeyState{}, nil)
	ms.vault.On("CreateTransitKey", ctx, ns.Name, "my-key", mock.Anything).Return(nil)
	ms.vault.On("UpdateTransitKeyConfig", ctx, ns.Name, "my-key", mock.Anything).Return(nil)
	ms.vault.On("SetTransitKeyCreatedTimeLedger", ctx, ns.Name, "my-key").Return(nil)
	ms.vault.On("PutPolicy", ctx, ns.Name, "alice-policy", mock.MatchedBy(func(s string) bool {
		return strings.Contains(s, "alice-kv/") && strings.Contains(s, `path "transit/encrypt/*"`)
	})).Return(nil)
	ms.vault.On("EnableOIDC", ctx, ns.Name).Return(nil)
	ms.vault.On("ConfigureOIDC", ctx, ns.Name, "alice@example.com").Return(nil)
	ms.vault.On("CreateOIDCRole", ctx, ns.Name, "alice@example.com", testReconcileBaseURL).Return(nil)
	ms.dash.On("Dashboard", ctx, ns).Return(nil)
	ms.kmsdb.On("Dashboard", ctx, ns).Return(nil)
	ms.grafana.On("GetGrafanaRBAC", ctx, ns).Return(nil, nil)
	ms.grafana.On("Reconcile", ctx, ns).Return(nil)
	ms.prom = &mockObsPrometheusRules{}
	ms.prom.On("Reconcile", ctx, ns).Return(nil)

	st, err := newSvc(ms).Reconcile(ctx, ns)
	assert.NoError(t, err)
	assert.Equal(t, "Success", st.Status)
	ms.dash.AssertCalled(t, "Dashboard", ctx, ns)
	ms.kmsdb.AssertCalled(t, "Dashboard", ctx, ns)
	ms.dash.AssertNotCalled(t, "Cleanup")
	ms.kmsdb.AssertNotCalled(t, "Cleanup")
	ms.vault.AssertCalled(t, "EnableKVEngine", ctx, ns.Name, "alice-kv")
	ms.vault.AssertCalled(t, "CreateTransitKey", ctx, ns.Name, "my-key", mock.Anything)
	ms.vault.AssertExpectations(t)
}

// transit + keys: [] → default transit policy + KMS dashboard; no CreateTransitKey.
func TestReconcile_TransitEmptyKeys_KMSDashboardNoKeyCreate(t *testing.T) {
	ctx := context.Background()
	ns := testOpenBaoNS("transit-empty-keys", 1, oneMemberTransitEmptyKeys(), v1alpha1.OpenBaoNamespaceStatus{})
	ms := &mockSetup{
		vault:   &mockOpenBaoVault{},
		dash:    &mockObsDashboard{},
		kmsdb:   &mockObsDashboard{},
		grafana: &mockObsGrafanaRBAC{},
	}
	vaultPrefix(ms.vault, ctx, ns.Name)
	ms.vault.On("EnableKVEngine", ctx, ns.Name, "transit-metadata").Return(nil)
	ms.vault.On("EnableTransitEngine", ctx, ns.Name).Return(nil)
	ms.vault.On("PutPolicy", ctx, ns.Name, "alice-policy", mock.MatchedBy(func(s string) bool {
		return strings.Contains(s, `path "transit/encrypt/*"`) &&
			strings.Contains(s, `path "transit/keys/*"`)
	})).Return(nil)
	ms.vault.On("EnableOIDC", ctx, ns.Name).Return(nil)
	ms.vault.On("ConfigureOIDC", ctx, ns.Name, "alice@example.com").Return(nil)
	ms.vault.On("CreateOIDCRole", ctx, ns.Name, "alice@example.com", testReconcileBaseURL).Return(nil)
	ms.dash.On("Dashboard", ctx, ns).Return(nil)
	ms.kmsdb.On("Dashboard", ctx, ns).Return(nil)
	ms.grafana.On("GetGrafanaRBAC", ctx, ns).Return(nil, nil)
	ms.grafana.On("Reconcile", ctx, ns).Return(nil)
	ms.prom = &mockObsPrometheusRules{}
	ms.prom.On("Reconcile", ctx, ns).Return(nil)

	st, err := newSvc(ms).Reconcile(ctx, ns)
	assert.NoError(t, err)
	assert.Equal(t, "Success", st.Status)
	ms.dash.AssertCalled(t, "Dashboard", ctx, ns)
	ms.kmsdb.AssertCalled(t, "Dashboard", ctx, ns)
	ms.vault.AssertNotCalled(t, "CreateTransitKey")
	ms.vault.AssertNotCalled(t, "ReadTransitKey")
	ms.vault.AssertExpectations(t)
}

// Transit membership policy matches catalyst: hard-delete, key config, global export.
func TestReconcile_TransitEngine_PolicyIncludesConfigHardDeleteAndGlobalExport(t *testing.T) {
	ctx := context.Background()
	ns := testOpenBaoNS("transit-policy", 1, oneMemberTransitPath(), v1alpha1.OpenBaoNamespaceStatus{})
	ms := &mockSetup{
		vault:   &mockOpenBaoVault{},
		dash:    &mockObsDashboard{},
		kmsdb:   &mockObsDashboard{},
		grafana: &mockObsGrafanaRBAC{},
	}
	ms.vault.On("CreateNamespace", ctx, ns.Name).Return(nil)
	ms.vault.On("CleanupOIDCRoles", ctx, ns.Name).Return()
	ms.vault.On("CleanupPolicies", ctx, ns.Name).Return()
	ms.vault.On("ListKVMountPaths", ctx).Return(map[string]struct{}{}, nil)
	ms.vault.On("GetProvisionedTransitKeyNames", ctx, ns.Name).Return(map[string]struct{}{}, nil)
	ms.vault.On("EnableKVEngine", ctx, ns.Name, "transit-metadata").Return(nil)
	ms.vault.On("EnableTransitEngine", ctx, ns.Name).Return(nil)
	ms.vault.On("ReadTransitKey", ctx, ns.Name, "my-key").Return(openbao.TransitKeyState{}, nil)
	ms.vault.On("CreateTransitKey", ctx, ns.Name, "my-key", mock.Anything).Return(nil)
	ms.vault.On("UpdateTransitKeyConfig", ctx, ns.Name, "my-key", mock.Anything).Return(nil)
	ms.vault.On("SetTransitKeyCreatedTimeLedger", ctx, ns.Name, "my-key").Return(nil)
	ms.vault.On("PutPolicy", ctx, ns.Name, "alice-policy", mock.MatchedBy(func(s string) bool {
		return strings.Contains(s, generateDefaultTransitPolicy()) &&
			strings.Contains(s, `path "transit/keys/+/config"`) &&
			strings.Contains(s, `capabilities = ["create", "read", "update", "delete", "list"]`) &&
			strings.Contains(s, `path "transit/export/+/*"`)
	})).Return(nil)
	ms.vault.On("EnableOIDC", ctx, ns.Name).Return(nil)
	ms.vault.On("ConfigureOIDC", ctx, ns.Name, "alice@example.com").Return(nil)
	ms.vault.On("CreateOIDCRole", ctx, ns.Name, "alice@example.com", testReconcileBaseURL).Return(nil)
	ms.dash.On("Dashboard", ctx, ns).Return(nil)
	ms.kmsdb.On("Dashboard", ctx, ns).Return(nil)
	ms.grafana.On("GetGrafanaRBAC", ctx, ns).Return(nil, nil)
	ms.grafana.On("Reconcile", ctx, ns).Return(nil)
	ms.prom = &mockObsPrometheusRules{}
	ms.prom.On("Reconcile", ctx, ns).Return(nil)

	st, err := newSvc(ms).Reconcile(ctx, ns)
	assert.NoError(t, err)
	assert.Equal(t, "Success", st.Status)
	ms.vault.AssertExpectations(t)
}

// Exportable on a CR key no longer adds per-key export; global export is always in the shared transit ACL.
func TestReconcile_TransitEngine_ExportableKeyPolicy(t *testing.T) {
	ctx := context.Background()
	exportable := true
	ns := testOpenBaoNS("transit-export", 1, []v1alpha1.Membership{
		{
			Name: "alice@example.com",
			Engines: []v1alpha1.Engine{
				{
					Type: "transit",
					Keys: []v1alpha1.TransitKey{
						{
							Name: "payment-key",
							KeyConfig: &v1alpha1.KeyConfig{
								Exportable: &exportable,
							},
						},
						{Name: "other-key"},
					},
				},
			},
		},
	}, v1alpha1.OpenBaoNamespaceStatus{})
	ms := &mockSetup{
		vault:   &mockOpenBaoVault{},
		dash:    &mockObsDashboard{},
		kmsdb:   &mockObsDashboard{},
		grafana: &mockObsGrafanaRBAC{},
	}
	ms.vault.On("CreateNamespace", ctx, ns.Name).Return(nil)
	ms.vault.On("CleanupOIDCRoles", ctx, ns.Name).Return()
	ms.vault.On("CleanupPolicies", ctx, ns.Name).Return()
	ms.vault.On("ListKVMountPaths", ctx).Return(map[string]struct{}{}, nil)
	ms.vault.On("GetProvisionedTransitKeyNames", ctx, ns.Name).Return(map[string]struct{}{}, nil)
	ms.vault.On("EnableKVEngine", ctx, ns.Name, "transit-metadata").Return(nil)
	ms.vault.On("EnableTransitEngine", ctx, ns.Name).Return(nil)
	for _, key := range []string{"payment-key", "other-key"} {
		ms.vault.On("ReadTransitKey", ctx, ns.Name, key).Return(openbao.TransitKeyState{}, nil)
		ms.vault.On("CreateTransitKey", ctx, ns.Name, key, mock.Anything).Return(nil)
		ms.vault.On("UpdateTransitKeyConfig", ctx, ns.Name, key, mock.Anything).Return(nil)
		ms.vault.On("SetTransitKeyCreatedTimeLedger", ctx, ns.Name, key).Return(nil)
	}
	ms.vault.On("PutPolicy", ctx, ns.Name, "alice-policy", mock.MatchedBy(func(s string) bool {
		return strings.Contains(s, generateDefaultTransitPolicy()) &&
			!strings.Contains(s, `path "transit/export/+/payment-key"`) &&
			strings.Contains(s, `path "transit/export/+/*"`)
	})).Return(nil)
	ms.vault.On("EnableOIDC", ctx, ns.Name).Return(nil)
	ms.vault.On("ConfigureOIDC", ctx, ns.Name, "alice@example.com").Return(nil)
	ms.vault.On("CreateOIDCRole", ctx, ns.Name, "alice@example.com", testReconcileBaseURL).Return(nil)
	ms.dash.On("Dashboard", ctx, ns).Return(nil)
	ms.kmsdb.On("Dashboard", ctx, ns).Return(nil)
	ms.grafana.On("GetGrafanaRBAC", ctx, ns).Return(nil, nil)
	ms.grafana.On("Reconcile", ctx, ns).Return(nil)
	ms.prom = &mockObsPrometheusRules{}
	ms.prom.On("Reconcile", ctx, ns).Return(nil)

	st, err := newSvc(ms).Reconcile(ctx, ns)
	assert.NoError(t, err)
	assert.Equal(t, "Success", st.Status)
	ms.vault.AssertExpectations(t)
}

// KMS dashboard is always created; error bubbles up as Failed status.
func TestReconcile_KMSDashboard_Error(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("boom")
	ns := testOpenBaoNS("transit-err", 1, oneMemberTransitPath(), v1alpha1.OpenBaoNamespaceStatus{})
	ms := defaultTransitMocks(ctx, ns)
	ms.kmsdb = &mockObsDashboard{}
	ms.kmsdb.On("Dashboard", ctx, ns).Return(boom)
	ms.grafana = &mockObsGrafanaRBAC{}

	st, err := newSvc(ms).Reconcile(ctx, ns)
	assert.Error(t, err)
	assert.Equal(t, "Failed", st.Status)
	ms.grafana.AssertNotCalled(t, "GetGrafanaRBAC")
}

// KMS dashboard is created even without a transit engine; Dashboard error bubbles up.
func TestReconcile_KMSDashboard_Error_KVOnly(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("boom")
	ns := testOpenBaoNS("kms-dash-err", 1, oneMemberOnePath(), v1alpha1.OpenBaoNamespaceStatus{})
	ms := defaultOneMemberMocks(ctx, ns)
	ms.kmsdb = &mockObsDashboard{}
	ms.kmsdb.On("Dashboard", ctx, ns).Return(boom)
	ms.grafana = &mockObsGrafanaRBAC{}

	st, err := newSvc(ms).Reconcile(ctx, ns)
	assert.Error(t, err)
	assert.Equal(t, "Failed", st.Status)
	ms.grafana.AssertNotCalled(t, "GetGrafanaRBAC")
}

// Cleanup path: kmsdb.Cleanup error is returned.
func TestReconcilerService_Cleanup_KMSDashboard_Error(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("boom")
	ns := testOpenBaoNS("cleanup-kms-err", 1, nil, v1alpha1.OpenBaoNamespaceStatus{})
	ms := defaultCleanupMocks(ctx, ns)
	ms.kmsdb = &mockObsDashboard{}
	ms.kmsdb.On("Cleanup", ctx, ns).Return(boom)
	ms.grafana = &mockObsGrafanaRBAC{}
	ms.prom = &mockObsPrometheusRules{}

	err := newSvc(ms).Cleanup(ctx, ns)
	assert.Error(t, err)
	ms.prom.AssertNotCalled(t, "Cleanup")
	ms.grafana.AssertNotCalled(t, "GetGrafanaRBAC")
}

// Reconcile call order (vault → dashboard → Grafana → Prometheus).
func TestReconcilerService_Reconcile_StepOrder(t *testing.T) {
	ctx := context.Background()
	ns := testOpenBaoNS("order-ns", 1, oneMemberOnePath(), v1alpha1.OpenBaoNamespaceStatus{})
	var order []string
	record := func(name string) func(mock.Arguments) {
		return func(mock.Arguments) { order = append(order, name) }
	}

	ms := defaultOneMemberMocks(ctx, ns)
	ms.vault = &mockOpenBaoVault{}
	ms.vault.On("CreateNamespace", ctx, ns.Name).Run(record("CreateNamespace")).Return(nil)
	ms.vault.On("EnableKVEngine", ctx, ns.Name, "transit-metadata").Run(record("EnableTransitMetadata")).Return(nil)
	ms.vault.On("EnableTransitEngine", ctx, ns.Name).Run(record("EnableTransitEngine")).Return(nil)
	ms.vault.On("CleanupOIDCRoles", ctx, ns.Name).Run(record("CleanupOIDCRoles")).Return()
	ms.vault.On("CleanupPolicies", ctx, ns.Name).Run(record("CleanupPolicies")).Return()
	ms.vault.On("ListKVMountPaths", ctx).Run(record("ListKVMountPaths")).Return(map[string]struct{}{}, nil)
	ms.vault.On("EnableKVEngine", ctx, ns.Name, "alice-kv").Run(record("EnableKVEngine")).Return(nil)
	ms.vault.On("PutPolicy", ctx, ns.Name, "alice-policy", mock.Anything).Run(record("PutPolicy")).Return(nil)
	ms.vault.On("EnableOIDC", ctx, ns.Name).Run(record("EnableOIDC")).Return(nil)
	ms.vault.On("ConfigureOIDC", ctx, ns.Name, "alice@example.com").Run(record("ConfigureOIDC")).Return(nil)
	ms.vault.On("CreateOIDCRole", ctx, ns.Name, "alice@example.com", testReconcileBaseURL).Run(record("CreateOIDCRole")).Return(nil)
	ms.vault.On("GetProvisionedTransitKeyNames", ctx, ns.Name).Run(record("GetProvisionedTransitKeyNames")).Return(map[string]struct{}{}, nil)
	expectVaultxPresets(ms.vault, ctx, ns.Name)

	ms.dash = &mockObsDashboard{}
	ms.dash.On("Dashboard", ctx, ns).Run(record("Dashboard")).Return(nil)

	// KMS dashboard is always created (not gated on transit engine).
	ms.kmsdb = &mockObsDashboard{}
	ms.kmsdb.On("Dashboard", ctx, ns).Run(record("KMSDashboard")).Return(nil)

	ms.grafana = &mockObsGrafanaRBAC{}
	ms.grafana.On("GetGrafanaRBAC", ctx, ns).Run(record("GetGrafanaRBAC")).Return(nil, nil)
	ms.grafana.On("Reconcile", ctx, ns).Run(record("GrafanaReconcile")).Return(nil)

	ms.prom = &mockObsPrometheusRules{}
	ms.prom.On("Reconcile", ctx, ns).Run(record("PrometheusReconcile")).Return(nil)

	_, err := newSvc(ms).Reconcile(ctx, ns)
	assert.NoError(t, err)
	assert.Equal(t,
		[]string{
			"CreateNamespace", "EnableTransitMetadata", "EnableTransitEngine",
			"CleanupOIDCRoles", "CleanupPolicies", "ListKVMountPaths",
			"EnableKVEngine", "PutPolicy", "EnableOIDC", "ConfigureOIDC", "CreateOIDCRole",
			"GetProvisionedTransitKeyNames",
			"Dashboard", "KMSDashboard", "GetGrafanaRBAC", "GrafanaReconcile", "PrometheusReconcile",
		},
		order,
		"reconciliation steps must execute in the defined order",
	)
}

// Cleanup: table-driven errors and mock expectations.
func TestReconcilerService_Cleanup(t *testing.T) {
	ctx := context.Background()
	ns := testOpenBaoNS("cleanup-ns", 1, nil, v1alpha1.OpenBaoNamespaceStatus{})
	boom := errors.New("boom")

	tests := []struct {
		name       string
		setupMocks func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup
		wantErr    bool
		assertFn   func(t *testing.T, ms *mockSetup)
	}{
		{
			name: "success — all steps",
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				return defaultCleanupMocks(ctx, ns)
			},
		},
		{
			name: "success — rbac present, DeleteRoleAndBinding called",
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultCleanupMocks(ctx, ns)
				rbac := &obs.TCLGrafanaRBAC{}
				ms.grafana = &mockObsGrafanaRBAC{}
				ms.grafana.On("GetGrafanaRBAC", ctx, ns).Return(rbac, nil)
				ms.grafana.On("DeleteRoleAndBinding", ctx, rbac, "vaultx-"+ns.Name+"-role").Return(nil)
				return ms
			},
		},
		{
			name: "error — DeleteNamespace fails with non-404 error",
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := &mockSetup{
					vault:   &mockOpenBaoVault{},
					dash:    &mockObsDashboard{},
					grafana: &mockObsGrafanaRBAC{},
				}
				ms.vault.On("DeleteNamespace", ctx, ns.Name).Return(boom)
				return ms
			},
			wantErr: true,
			assertFn: func(t *testing.T, ms *mockSetup) {
				ms.dash.AssertNotCalled(t, "Cleanup")
			},
		},
		{
			// Simulates the second Metacontroller finalize call: namespace already deleted in
			// call 1, so OpenBao returns 404. The real defaultVaultOps.DeleteNamespace now
			// treats 404 as success (idempotent). The mock returns nil to represent this —
			// the 404→nil translation is tested in the real implementation, not the mock layer.
			name: "success — DeleteNamespace already gone (idempotent second finalize call)",
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultCleanupMocks(ctx, ns)
				// Override: mock returns nil to simulate the 404→success translation
				ms.vault = &mockOpenBaoVault{}
				ms.vault.On("DeleteNamespace", ctx, ns.Name).Return(nil)
				ms.dash.On("Cleanup", ctx, ns).Return(nil)
				ms.prom = &mockObsPrometheusRules{}
				ms.prom.On("Cleanup", ctx, ns).Return(nil).Maybe()
				ms.grafana.On("GetGrafanaRBAC", ctx, ns).Return(nil, nil)
				return ms
			},
		},
		{
			name: "error — dashboard Cleanup fails",
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultCleanupMocks(ctx, ns)
				ms.dash = &mockObsDashboard{}
				ms.dash.On("Cleanup", ctx, ns).Return(boom)
				// db.Cleanup fails before kmsdb is reached.
				ms.kmsdb = &mockObsDashboard{}
				ms.prom = &mockObsPrometheusRules{}
				ms.prom.On("Cleanup", ctx, ns).Return(nil).Maybe()
				ms.grafana = &mockObsGrafanaRBAC{}
				return ms
			},
			wantErr: true,
			assertFn: func(t *testing.T, ms *mockSetup) {
				ms.grafana.AssertNotCalled(t, "GetGrafanaRBAC")
				ms.prom.AssertNotCalled(t, "Cleanup")
				ms.kmsdb.AssertNotCalled(t, "Cleanup")
			},
		},
		{
			name: "error — Prometheus Cleanup fails",
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultCleanupMocks(ctx, ns)
				ms.prom = &mockObsPrometheusRules{}
				ms.prom.On("Cleanup", ctx, ns).Return(boom)
				ms.grafana = &mockObsGrafanaRBAC{}
				return ms
			},
			wantErr: true,
			assertFn: func(t *testing.T, ms *mockSetup) {
				ms.grafana.AssertNotCalled(t, "GetGrafanaRBAC")
			},
		},
		{
			name: "error — GetGrafanaRBAC fails",
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultCleanupMocks(ctx, ns)
				ms.grafana = &mockObsGrafanaRBAC{}
				ms.grafana.On("GetGrafanaRBAC", ctx, ns).Return(nil, boom)
				return ms
			},
			wantErr: true,
		},
		{
			name: "error — DeleteRoleAndBinding fails",
			setupMocks: func(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) *mockSetup {
				ms := defaultCleanupMocks(ctx, ns)
				rbac := &obs.TCLGrafanaRBAC{}
				ms.grafana = &mockObsGrafanaRBAC{}
				ms.grafana.On("GetGrafanaRBAC", ctx, ns).Return(rbac, nil)
				ms.grafana.On("DeleteRoleAndBinding", ctx, rbac, "vaultx-"+ns.Name+"-role").Return(boom)
				return ms
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ms := tc.setupMocks(ctx, ns)
			svc := newSvc(ms)
			err := svc.Cleanup(ctx, ns)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
			ms.vault.AssertExpectations(t)
			ms.dash.AssertExpectations(t)
			ms.grafana.AssertExpectations(t)
			if ms.prom != nil {
				ms.prom.AssertExpectations(t)
			}
			if tc.assertFn != nil {
				tc.assertFn(t, ms)
			}
		})
	}
}

// Cleanup call order: DeleteNamespace → KV dashboard → KMS dashboard → Prometheus → Grafana Get.
func TestReconcilerService_Cleanup_StepOrder(t *testing.T) {
	ctx := context.Background()
	ns := testOpenBaoNS("cleanup-order", 1, nil, v1alpha1.OpenBaoNamespaceStatus{})
	var order []string
	record := func(name string) func(mock.Arguments) {
		return func(mock.Arguments) { order = append(order, name) }
	}

	ms := defaultCleanupMocks(ctx, ns)
	ms.vault = &mockOpenBaoVault{}
	ms.vault.On("DeleteNamespace", ctx, ns.Name).Run(record("DeleteNamespace")).Return(nil)
	ms.dash = &mockObsDashboard{}
	ms.dash.On("Cleanup", ctx, ns).Run(record("DashboardCleanup")).Return(nil)
	ms.kmsdb = &mockObsDashboard{}
	ms.kmsdb.On("Cleanup", ctx, ns).Run(record("KMSDashboardCleanup")).Return(nil)
	ms.prom = &mockObsPrometheusRules{}
	ms.prom.On("Cleanup", ctx, ns).Run(record("PrometheusCleanup")).Return(nil)
	ms.grafana = &mockObsGrafanaRBAC{}
	ms.grafana.On("GetGrafanaRBAC", ctx, ns).Run(record("GetGrafanaRBAC")).Return(nil, nil)

	assert.NoError(t, newSvc(ms).Cleanup(ctx, ns))
	assert.Equal(t,
		[]string{"DeleteNamespace", "DashboardCleanup", "KMSDashboardCleanup", "PrometheusCleanup", "GetGrafanaRBAC"},
		order,
	)
}

func TestReconcile_PerTenantIngress_CreateOIDCRoleUsesTenantHost(t *testing.T) {
	const hostSuffix = "cloudservices.example.com"
	ctx := context.Background()
	ns := testOpenBaoNS("praneeth", 1, oneMemberOnePath(), v1alpha1.OpenBaoNamespaceStatus{})
	ns.UID = "0a13b000-0000-0000-0000-000000000000"
	ns.Spec.ExternalIP = "10.10.10.10"
	ns.Spec.PublicIP = "49.0.0.1"
	tenantBase := networking.OpenBaoUIBaseURL(ns, "punesp1", hostSuffix)
	ms := &mockSetup{
		vault:   &mockOpenBaoVault{},
		dash:    &mockObsDashboard{},
		kmsdb:   &mockObsDashboard{},
		grafana: &mockObsGrafanaRBAC{},
	}
	vaultPrefix(ms.vault, ctx, ns.Name)
	vaultOneMember(ms.vault, ctx, ns.Name, tenantBase)
	ms.dash.On("Dashboard", ctx, ns).Return(nil)
	ms.kmsdb.On("Dashboard", ctx, ns).Return(nil)
	ms.grafana.On("GetGrafanaRBAC", ctx, ns).Return(nil, nil)
	ms.grafana.On("Reconcile", ctx, ns).Return(nil)
	ms.prom = &mockObsPrometheusRules{}
	ms.prom.On("Reconcile", ctx, ns).Return(nil).Maybe()
	istio := &mockIstioRouting{}
	istio.On("Reconcile", ctx, ns).Return(networking.IstioRoutingResult{
		NamespaceReady: true, IPAddressPoolReady: true, IstioPaaSReady: true,
		GatewayReady: true, VirtualServiceReady: true,
	}, nil)
	svc := newSvc(ms)
	svc.ingressHostSuffix = hostSuffix
	svc.destinationClusterName = "punesp1"
	svc.istioRouting = istio
	st, err := svc.Reconcile(ctx, ns)
	assert.NoError(t, err)
	assert.Equal(t, "Success", st.Status)
	ms.vault.AssertExpectations(t)
}

func TestReconcile_ExternalIPOnly_ReconcilesPerTenantIstio(t *testing.T) {
	const hostSuffix = "cloudservices.example.com"
	ctx := context.Background()
	ns := testOpenBaoNS("shashank", 1, oneMemberOnePath(), v1alpha1.OpenBaoNamespaceStatus{})
	ns.UID = "2ebd4cb4-7e5f-46eb-9435-8e4a21f2a055"
	ns.Spec.ExternalIP = "10.10.10.10"
	tenantBase := networking.OpenBaoUIBaseURL(ns, "punesp1", hostSuffix)

	ms := &mockSetup{
		vault:   &mockOpenBaoVault{},
		dash:    &mockObsDashboard{},
		kmsdb:   &mockObsDashboard{},
		grafana: &mockObsGrafanaRBAC{},
	}
	vaultPrefix(ms.vault, ctx, ns.Name)
	vaultOneMember(ms.vault, ctx, ns.Name, tenantBase)
	ms.dash.On("Dashboard", ctx, ns).Return(nil)
	ms.kmsdb.On("Dashboard", ctx, ns).Return(nil)
	ms.grafana.On("GetGrafanaRBAC", ctx, ns).Return(nil, nil)
	ms.grafana.On("Reconcile", ctx, ns).Return(nil)
	ms.prom = &mockObsPrometheusRules{}
	ms.prom.On("Reconcile", ctx, ns).Return(nil).Maybe()
	istio := &mockIstioRouting{}
	istio.On("Reconcile", ctx, ns).Return(networking.IstioRoutingResult{
		NamespaceReady: true, IPAddressPoolReady: true, IstioPaaSReady: true,
		GatewayReady: true, VirtualServiceReady: true,
	}, nil)
	svc := newSvc(ms)
	svc.ingressHostSuffix = hostSuffix
	svc.destinationClusterName = "punesp1"
	svc.istioRouting = istio

	st, err := svc.Reconcile(ctx, ns)
	assert.NoError(t, err)
	assert.Equal(t, "Success", st.Status)
	assert.Equal(t, networking.OpenBaoUIURL(ns, "punesp1", hostSuffix), st.URL)
	assert.Empty(t, st.IngressVIP)
	istio.AssertExpectations(t)
	istio.AssertNotCalled(t, "Cleanup")
}

func TestReconcilerService_Cleanup_AlwaysCleansIstioWhenWired(t *testing.T) {
	ctx := context.Background()
	ns := testOpenBaoNS("cleanup-ns", 1, nil, v1alpha1.OpenBaoNamespaceStatus{})

	ms := defaultCleanupMocks(ctx, ns)
	istio := &mockIstioRouting{}
	istio.On("Cleanup", ctx, ns).Return(nil)
	svc := newSvc(ms)
	svc.istioRouting = istio

	assert.NoError(t, svc.Cleanup(ctx, ns))
	istio.AssertExpectations(t)
}

func TestReconcilerService_initialStatusURL(t *testing.T) {
	const hostSuffix = "cloudservices.example.com"
	r := &ReconcilerService{
		baseURL:    "https://openbao.central.example.com",
		ingressVIP: "100.107.12.150",
	}
	ns := &v1alpha1.OpenBaoNamespace{}
	ns.Name = "shashank"

	assert.Equal(t,
		"https://openbao.central.example.com/ui/vault/auth?namespace=shashank&with=oidc",
		r.initialStatusURL(ns),
	)

	ns.Spec.ExternalIP = "10.10.10.10"
	assert.Empty(t, r.initialStatusURL(ns))

	ns.Spec.PublicIP = "49.0.0.1"
	assert.Empty(t, r.initialStatusURL(ns))
}

func TestReconcilerService_openBaoBaseURL(t *testing.T) {
	const hostSuffix = "cloudservices.example.com"
	r := &ReconcilerService{
		baseURL:    "https://openbao.central.example.com",
		ingressVIP: "100.107.12.150",
	}
	ns := &v1alpha1.OpenBaoNamespace{
		ObjectMeta: metav1.ObjectMeta{Name: "shashank", UID: "2ebd4cb4-7e5f-46eb-9435-8e4a21f2a055"},
	}

	assert.Equal(t, "https://openbao.central.example.com", r.openBaoBaseURL(ns))

	r.ingressHostSuffix = hostSuffix
	r.destinationClusterName = "punesp1"
	assert.Equal(t, "https://openbao.central.example.com", r.openBaoBaseURL(ns))

	ns.Spec.ExternalIP = "10.10.10.10"
	assert.Equal(t, networking.OpenBaoUIBaseURL(ns, "punesp1", hostSuffix), r.openBaoBaseURL(ns))

	ns.Spec.PublicIP = "49.0.0.1"
	assert.Equal(t, networking.OpenBaoUIBaseURL(ns, "punesp1", hostSuffix), r.openBaoBaseURL(ns))
}

// newReconcilerService sets baseURL and ingressVIP from ctor args.
func TestNewReconcilerService(t *testing.T) {
	const (
		baseURL    = "https://openbao.example.com"
		ingressVIP = "10.0.0.1"
	)
	svc := newReconcilerService(
		zerolog.Nop(), baseURL, ingressVIP,
		&mockOpenBaoVault{}, &mockObsDashboard{}, &mockObsDashboard{}, &mockObsGrafanaRBAC{}, &mockObsPrometheusRules{},
	)
	assert.NotNil(t, svc)
	assert.Equal(t, baseURL, svc.baseURL)
	assert.Equal(t, ingressVIP, svc.ingressVIP)
}

// cleanupKVEngines: ListKVMountPaths / Unmount behavior with mock vault.
func TestReconcilerService_CleanupKVEngines(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("boom")

	t.Run("ListKVMountPaths error propagates", func(t *testing.T) {
		v := &mockOpenBaoVault{}
		v.On("ListKVMountPaths", ctx).Return(nil, boom)
		svc := &ReconcilerService{vault: v, logger: zerolog.Nop()}
		assert.Error(t, svc.cleanupKVEngines(ctx, &v1alpha1.OpenBaoNamespace{}))
		v.AssertExpectations(t)
	})

	t.Run("no orphan engines — Unmount not called", func(t *testing.T) {
		v := &mockOpenBaoVault{}
		v.On("ListKVMountPaths", ctx).Return(map[string]struct{}{"keep": {}}, nil)
		svc := &ReconcilerService{vault: v, logger: zerolog.Nop()}
		ns := &v1alpha1.OpenBaoNamespace{
			Spec: v1alpha1.OpenBaoNamespaceSpec{
				Memberships: []v1alpha1.Membership{
					{Engines: []v1alpha1.Engine{{Paths: []v1alpha1.Path{{Name: "keep"}}}}},
				},
			},
		}
		assert.NoError(t, svc.cleanupKVEngines(ctx, ns))
		v.AssertNotCalled(t, "Unmount")
		v.AssertExpectations(t)
	})

	t.Run("orphan engine is unmounted successfully", func(t *testing.T) {
		v := &mockOpenBaoVault{}
		v.On("ListKVMountPaths", ctx).Return(map[string]struct{}{"orphan": {}, "keep": {}}, nil)
		v.On("Unmount", ctx, "orphan").Return(nil)
		svc := &ReconcilerService{vault: v, logger: zerolog.Nop()}
		ns := &v1alpha1.OpenBaoNamespace{
			Spec: v1alpha1.OpenBaoNamespaceSpec{
				Memberships: []v1alpha1.Membership{
					{Engines: []v1alpha1.Engine{{Paths: []v1alpha1.Path{{Name: "keep"}}}}},
				},
			},
		}
		assert.NoError(t, svc.cleanupKVEngines(ctx, ns))
		v.AssertExpectations(t)
	})

	t.Run("Unmount error propagates", func(t *testing.T) {
		v := &mockOpenBaoVault{}
		v.On("ListKVMountPaths", ctx).Return(map[string]struct{}{"orphan": {}}, nil)
		v.On("Unmount", ctx, "orphan").Return(boom)
		svc := &ReconcilerService{vault: v, logger: zerolog.Nop()}
		assert.Error(t, svc.cleanupKVEngines(ctx, &v1alpha1.OpenBaoNamespace{}))
		v.AssertExpectations(t)
	})

	t.Run("all engines desired — nothing unmounted", func(t *testing.T) {
		v := &mockOpenBaoVault{}
		v.On("ListKVMountPaths", ctx).Return(map[string]struct{}{"a": {}, "b": {}}, nil)
		svc := &ReconcilerService{vault: v, logger: zerolog.Nop()}
		ns := &v1alpha1.OpenBaoNamespace{
			Spec: v1alpha1.OpenBaoNamespaceSpec{
				Memberships: []v1alpha1.Membership{
					{Engines: []v1alpha1.Engine{{Paths: []v1alpha1.Path{{Name: "a"}, {Name: "b"}}}}},
				},
			},
		}
		assert.NoError(t, svc.cleanupKVEngines(ctx, ns))
		v.AssertNotCalled(t, "Unmount")
		v.AssertExpectations(t)
	})

	t.Run("empty actual mounts — nothing to do", func(t *testing.T) {
		v := &mockOpenBaoVault{}
		v.On("ListKVMountPaths", ctx).Return(map[string]struct{}{}, nil)
		svc := &ReconcilerService{vault: v, logger: zerolog.Nop()}
		assert.NoError(t, svc.cleanupKVEngines(ctx, &v1alpha1.OpenBaoNamespace{}))
		v.AssertNotCalled(t, "Unmount")
		v.AssertExpectations(t)
	})
}

func transitKeysNS(name string, keys ...string) *v1alpha1.OpenBaoNamespace {
	var tk []v1alpha1.TransitKey
	for _, k := range keys {
		tk = append(tk, v1alpha1.TransitKey{Name: k})
	}
	return &v1alpha1.OpenBaoNamespace{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: v1alpha1.OpenBaoNamespaceSpec{
			Memberships: []v1alpha1.Membership{
				{Engines: []v1alpha1.Engine{{Type: "transit", Keys: tk}}},
			},
		},
	}
}

func transitKeysSet(got []string) map[string]struct{} {
	set := make(map[string]struct{}, len(got))
	for _, v := range got {
		set[v] = struct{}{}
	}
	return set
}

func TestParseProvisionedTransitKeyNames(t *testing.T) {
	tests := []struct {
		name string
		in   map[string]interface{}
		want map[string]struct{}
	}{
		{
			name: "empty fields",
			in:   map[string]interface{}{},
			want: map[string]struct{}{},
		},
		{
			name: "parses CreatedTime key names",
			in: map[string]interface{}{
				"my-keyCreatedTime":   "2026-06-03T09:42:46",
				"test-keyCreatedTime": "2026-06-03T10:42:35",
			},
			want: map[string]struct{}{
				"my-key":   {},
				"test-key": {},
			},
		},
		{
			name: "ignores legacy AutoRotate fields",
			in: map[string]interface{}{
				"test-keyAutoRotate": "0s",
			},
			want: map[string]struct{}{},
		},
		{
			name: "ignores bare CreatedTime suffix field",
			in: map[string]interface{}{
				openbao.TransitKeyCreatedTimeSuffix: "2026-06-03T09:42:46",
			},
			want: map[string]struct{}{},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parseProvisionedTransitKeyNames(tc.in)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestDesiredTransitKeys(t *testing.T) {
	tests := []struct {
		name     string
		ns       *v1alpha1.OpenBaoNamespace
		wantLen  int
		wantKeys []string
	}{
		{
			name:    "empty spec",
			ns:      &v1alpha1.OpenBaoNamespace{},
			wantLen: 0,
		},
		{
			name:     "transit keys from CR",
			ns:       transitKeysNS("ns", "my-key", "test-key"),
			wantLen:  2,
			wantKeys: []string{"my-key", "test-key"},
		},
		{
			name: "kv engine paths are ignored",
			ns: &v1alpha1.OpenBaoNamespace{
				Spec: v1alpha1.OpenBaoNamespaceSpec{
					Memberships: []v1alpha1.Membership{
						{Engines: []v1alpha1.Engine{{Type: "kv", Paths: []v1alpha1.Path{{Name: "kv-path"}}}}},
					},
				},
			},
			wantLen: 0,
		},
		{
			name: "duplicate keys across memberships are deduplicated",
			ns: &v1alpha1.OpenBaoNamespace{
				Spec: v1alpha1.OpenBaoNamespaceSpec{
					Memberships: []v1alpha1.Membership{
						{Engines: []v1alpha1.Engine{{Type: "transit", Keys: []v1alpha1.TransitKey{{Name: "shared"}}}}},
						{Engines: []v1alpha1.Engine{{Type: "transit", Keys: []v1alpha1.TransitKey{{Name: "shared"}}}}},
					},
				},
			},
			wantLen:  1,
			wantKeys: []string{"shared"},
		},
		{
			name: "empty key name is skipped",
			ns: &v1alpha1.OpenBaoNamespace{
				Spec: v1alpha1.OpenBaoNamespaceSpec{
					Memberships: []v1alpha1.Membership{
						{Engines: []v1alpha1.Engine{{Type: "transit", Keys: []v1alpha1.TransitKey{{Name: ""}, {Name: "ok"}}}}},
					},
				},
			},
			wantLen:  1,
			wantKeys: []string{"ok"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := desiredTransitKeys(tc.ns)
			assert.Len(t, got, tc.wantLen)
			for _, key := range tc.wantKeys {
				_, ok := got[key]
				assert.True(t, ok, "missing key %q", key)
			}
		})
	}
}

func TestTransitKeysToDelete(t *testing.T) {
	tests := []struct {
		name         string
		provisioned  map[string]struct{}
		desired      map[string]struct{}
		wantLen      int
		wantContains []string
	}{
		{
			name:        "nothing to delete — all provisioned keys still in CR",
			provisioned: map[string]struct{}{"my-key": {}, "test-key": {}},
			desired:     map[string]struct{}{"my-key": {}, "test-key": {}},
			wantLen:     0,
		},
		{
			name:         "orphan provisioned key removed from CR",
			provisioned:  map[string]struct{}{"my-key": {}, "dummy-key": {}},
			desired:      map[string]struct{}{"my-key": {}},
			wantLen:      1,
			wantContains: []string{"dummy-key"},
		},
		{
			name:         "all provisioned keys orphaned",
			provisioned:  map[string]struct{}{"a": {}, "b": {}},
			desired:      map[string]struct{}{},
			wantLen:      2,
			wantContains: []string{"a", "b"},
		},
		{
			name:        "empty provisioned ledger",
			provisioned: map[string]struct{}{},
			desired:     map[string]struct{}{"my-key": {}},
			wantLen:     0,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := transitKeysToDelete(tc.provisioned, tc.desired)
			assert.Len(t, got, tc.wantLen)
			gotSet := transitKeysSet(got)
			for _, key := range tc.wantContains {
				_, ok := gotSet[key]
				assert.True(t, ok, "expected %q in delete list %v", key, got)
			}
		})
	}
}

func TestReconcilerService_CleanupOrphanTransitKeys(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("boom")
	ns := transitKeysNS("praneeth", "my-key", "test-key")

	t.Run("GetProvisionedTransitKeyNames error propagates", func(t *testing.T) {
		v := &mockOpenBaoVault{}
		v.On("GetProvisionedTransitKeyNames", ctx, ns.Name).Return(nil, boom)
		svc := &ReconcilerService{vault: v, logger: zerolog.Nop()}
		assert.Error(t, svc.cleanupOrphanTransitKeys(ctx, ns))
		v.AssertExpectations(t)
	})

	t.Run("empty provisioned ledger — no deletes", func(t *testing.T) {
		v := &mockOpenBaoVault{}
		v.On("GetProvisionedTransitKeyNames", ctx, ns.Name).Return(map[string]struct{}{}, nil)
		svc := &ReconcilerService{vault: v, logger: zerolog.Nop()}
		assert.NoError(t, svc.cleanupOrphanTransitKeys(ctx, ns))
		v.AssertNotCalled(t, "DeleteTransitKey")
		v.AssertNotCalled(t, "RemoveProvisionedTransitKey")
		v.AssertExpectations(t)
	})

	t.Run("no orphans — DeleteTransitKey not called", func(t *testing.T) {
		v := &mockOpenBaoVault{}
		v.On("GetProvisionedTransitKeyNames", ctx, ns.Name).Return(map[string]struct{}{
			"my-key":   {},
			"test-key": {},
		}, nil)
		svc := &ReconcilerService{vault: v, logger: zerolog.Nop()}
		assert.NoError(t, svc.cleanupOrphanTransitKeys(ctx, ns))
		v.AssertNotCalled(t, "DeleteTransitKey")
		v.AssertNotCalled(t, "RemoveProvisionedTransitKey")
		v.AssertExpectations(t)
	})

	t.Run("orphan key is deleted and ledger entry removed", func(t *testing.T) {
		v := &mockOpenBaoVault{}
		v.On("GetProvisionedTransitKeyNames", ctx, ns.Name).Return(map[string]struct{}{
			"my-key":    {},
			"test-key":  {},
			"dummy-key": {},
		}, nil)
		v.On("ReadTransitKey", ctx, ns.Name, "dummy-key").Return(openbao.TransitKeyState{Exists: true, DeletionAllowed: true}, nil)
		v.On("DeleteTransitKey", ctx, ns.Name, "dummy-key").Return(nil)
		v.On("RemoveProvisionedTransitKey", ctx, ns.Name, "dummy-key").Return(nil)
		svc := &ReconcilerService{vault: v, logger: zerolog.Nop()}
		assert.NoError(t, svc.cleanupOrphanTransitKeys(ctx, ns))
		v.AssertExpectations(t)
	})

	t.Run("orphan key with deletion_allowed false is skipped without error", func(t *testing.T) {
		v := &mockOpenBaoVault{}
		v.On("GetProvisionedTransitKeyNames", ctx, ns.Name).Return(map[string]struct{}{"blocked-key": {}}, nil)
		v.On("ReadTransitKey", ctx, ns.Name, "blocked-key").Return(openbao.TransitKeyState{Exists: true, DeletionAllowed: false}, nil)
		svc := &ReconcilerService{vault: v, logger: zerolog.Nop()}
		assert.NoError(t, svc.cleanupOrphanTransitKeys(ctx, &v1alpha1.OpenBaoNamespace{ObjectMeta: metav1.ObjectMeta{Name: ns.Name}}))
		v.AssertNotCalled(t, "DeleteTransitKey")
		v.AssertNotCalled(t, "RemoveProvisionedTransitKey")
		v.AssertExpectations(t)
	})

	t.Run("orphan key already gone removes ledger only", func(t *testing.T) {
		v := &mockOpenBaoVault{}
		v.On("GetProvisionedTransitKeyNames", ctx, ns.Name).Return(map[string]struct{}{"gone-key": {}}, nil)
		v.On("ReadTransitKey", ctx, ns.Name, "gone-key").Return(openbao.TransitKeyState{}, nil)
		v.On("RemoveProvisionedTransitKey", ctx, ns.Name, "gone-key").Return(nil)
		svc := &ReconcilerService{vault: v, logger: zerolog.Nop()}
		assert.NoError(t, svc.cleanupOrphanTransitKeys(ctx, &v1alpha1.OpenBaoNamespace{ObjectMeta: metav1.ObjectMeta{Name: ns.Name}}))
		v.AssertNotCalled(t, "DeleteTransitKey")
		v.AssertExpectations(t)
	})

	t.Run("DeleteTransitKey error propagates", func(t *testing.T) {
		v := &mockOpenBaoVault{}
		v.On("GetProvisionedTransitKeyNames", ctx, ns.Name).Return(map[string]struct{}{"orphan": {}}, nil)
		v.On("ReadTransitKey", ctx, ns.Name, "orphan").Return(openbao.TransitKeyState{Exists: true, DeletionAllowed: true}, nil)
		v.On("DeleteTransitKey", ctx, ns.Name, "orphan").Return(boom)
		svc := &ReconcilerService{vault: v, logger: zerolog.Nop()}
		assert.Error(t, svc.cleanupOrphanTransitKeys(ctx, &v1alpha1.OpenBaoNamespace{ObjectMeta: metav1.ObjectMeta{Name: ns.Name}}))
		v.AssertNotCalled(t, "RemoveProvisionedTransitKey")
		v.AssertExpectations(t)
	})

	t.Run("RemoveProvisionedTransitKey error propagates", func(t *testing.T) {
		v := &mockOpenBaoVault{}
		v.On("GetProvisionedTransitKeyNames", ctx, ns.Name).Return(map[string]struct{}{"orphan": {}}, nil)
		v.On("ReadTransitKey", ctx, ns.Name, "orphan").Return(openbao.TransitKeyState{Exists: true, DeletionAllowed: true}, nil)
		v.On("DeleteTransitKey", ctx, ns.Name, "orphan").Return(nil)
		v.On("RemoveProvisionedTransitKey", ctx, ns.Name, "orphan").Return(boom)
		svc := &ReconcilerService{vault: v, logger: zerolog.Nop()}
		assert.Error(t, svc.cleanupOrphanTransitKeys(ctx, &v1alpha1.OpenBaoNamespace{ObjectMeta: metav1.ObjectMeta{Name: ns.Name}}))
		v.AssertExpectations(t)
	})
}

func TestReconcileTransitKey(t *testing.T) {
	ctx := context.Background()
	const ns, user = "praneeth", "alice@example.com"

	t.Run("new key — creates ledger entry and applies tunable config", func(t *testing.T) {
		v := &mockOpenBaoVault{}
		opts := openbao.TransitKeyCreateOptions{KeyType: "aes256-gcm96"}
		exportable := true
		deletionAllowed := false // omitted in CR → default false
		configOpts := openbao.TransitKeyConfigOptions{
			Exportable:         &exportable,
			DeletionAllowed:    &deletionAllowed,
			AutoRotationPeriod: "24h",
		}
		v.On("ReadTransitKey", ctx, ns, "new-key").Return(openbao.TransitKeyState{}, nil).Once()
		v.On("CreateTransitKey", ctx, ns, "new-key", opts).Return(nil)
		v.On("ReadTransitKey", ctx, ns, "new-key").Return(openbao.TransitKeyState{Exists: true, LatestVersion: 1}, nil).Once()
		v.On("UpdateTransitKeyConfig", ctx, ns, "new-key", configOpts).Return(nil)
		v.On("SetTransitKeyCreatedTimeLedger", ctx, ns, "new-key").Return(nil)
		svc := &ReconcilerService{vault: v, logger: zerolog.Nop()}
		key := v1alpha1.TransitKey{
			Name: "new-key",
			KeyConfig: &v1alpha1.KeyConfig{
				KeyType:            "aes256-gcm96",
				Exportable:         &exportable,
				AutoRotationPeriod: "24h",
			},
		}
		assert.NoError(t, svc.reconcileTransitKey(ctx, ns, user, key))
		v.AssertExpectations(t)
	})

	t.Run("existing key without ledger — seeds ledger and reconciles tunable config", func(t *testing.T) {
		v := &mockOpenBaoVault{}
		minEnc := 1
		deletionAllowed := false
		configOpts := openbao.TransitKeyConfigOptions{
			DeletionAllowed:      &deletionAllowed,
			MinEncryptionVersion: &minEnc,
		}
		v.On("ReadTransitKey", ctx, ns, "my-key").Return(openbao.TransitKeyState{Exists: true, LatestVersion: 2}, nil)
		v.On("GetProvisionedTransitKeyNames", ctx, ns).Return(map[string]struct{}{}, nil)
		v.On("SetTransitKeyCreatedTimeLedger", ctx, ns, "my-key").Return(nil)
		v.On("UpdateTransitKeyConfig", ctx, ns, "my-key", configOpts).Return(nil)
		svc := &ReconcilerService{vault: v, logger: zerolog.Nop()}
		key := v1alpha1.TransitKey{
			Name: "my-key",
			KeyConfig: &v1alpha1.KeyConfig{
				ConvergentEncryption: true,
				Derived:              false,
				MinEncryptionVersion: &minEnc,
			},
		}
		assert.NoError(t, svc.reconcileTransitKey(ctx, ns, user, key))
		v.AssertNotCalled(t, "CreateTransitKey")
		v.AssertExpectations(t)
	})

	t.Run("existing key with ledger — reconciles deletionAllowed", func(t *testing.T) {
		v := &mockOpenBaoVault{}
		deletionAllowed := true
		configOpts := openbao.TransitKeyConfigOptions{DeletionAllowed: &deletionAllowed}
		v.On("ReadTransitKey", ctx, ns, "my-key").Return(openbao.TransitKeyState{Exists: true, LatestVersion: 1}, nil)
		v.On("GetProvisionedTransitKeyNames", ctx, ns).Return(map[string]struct{}{"my-key": {}}, nil)
		v.On("UpdateTransitKeyConfig", ctx, ns, "my-key", configOpts).Return(nil)
		svc := &ReconcilerService{vault: v, logger: zerolog.Nop()}
		key := v1alpha1.TransitKey{
			Name: "my-key",
			KeyConfig: &v1alpha1.KeyConfig{
				DeletionAllowed: &deletionAllowed,
			},
		}
		assert.NoError(t, svc.reconcileTransitKey(ctx, ns, user, key))
		v.AssertExpectations(t)
	})

	t.Run("existing key — honors deletionAllowed false", func(t *testing.T) {
		v := &mockOpenBaoVault{}
		deletionAllowed := false
		configOpts := openbao.TransitKeyConfigOptions{DeletionAllowed: &deletionAllowed}
		v.On("ReadTransitKey", ctx, ns, "my-key").Return(openbao.TransitKeyState{Exists: true, LatestVersion: 1}, nil)
		v.On("GetProvisionedTransitKeyNames", ctx, ns).Return(map[string]struct{}{"my-key": {}}, nil)
		v.On("UpdateTransitKeyConfig", ctx, ns, "my-key", configOpts).Return(nil)
		svc := &ReconcilerService{vault: v, logger: zerolog.Nop()}
		key := v1alpha1.TransitKey{
			Name: "my-key",
			KeyConfig: &v1alpha1.KeyConfig{
				DeletionAllowed: &deletionAllowed,
			},
		}
		assert.NoError(t, svc.reconcileTransitKey(ctx, ns, user, key))
		v.AssertExpectations(t)
	})

	t.Run("existing key with ledger — reconciles tunable config only", func(t *testing.T) {
		v := &mockOpenBaoVault{}
		minDec := 1
		deletionAllowed := false
		configOpts := openbao.TransitKeyConfigOptions{
			DeletionAllowed:      &deletionAllowed,
			MinDecryptionVersion: &minDec,
		}
		v.On("ReadTransitKey", ctx, ns, "my-key").Return(openbao.TransitKeyState{Exists: true, LatestVersion: 2}, nil)
		v.On("GetProvisionedTransitKeyNames", ctx, ns).Return(map[string]struct{}{"my-key": {}}, nil)
		v.On("UpdateTransitKeyConfig", ctx, ns, "my-key", configOpts).Return(nil)
		svc := &ReconcilerService{vault: v, logger: zerolog.Nop()}
		key := v1alpha1.TransitKey{
			Name: "my-key",
			KeyConfig: &v1alpha1.KeyConfig{
				MinDecryptionVersion: &minDec,
			},
		}
		assert.NoError(t, svc.reconcileTransitKey(ctx, ns, user, key))
		v.AssertNotCalled(t, "CreateTransitKey")
		v.AssertNotCalled(t, "SetTransitKeyCreatedTimeLedger")
		v.AssertExpectations(t)
	})

	t.Run("convergent encryption without derived is rejected before create", func(t *testing.T) {
		v := &mockOpenBaoVault{}
		v.On("ReadTransitKey", ctx, ns, "bad-key").Return(openbao.TransitKeyState{}, nil)
		svc := &ReconcilerService{vault: v, logger: zerolog.Nop()}
		key := v1alpha1.TransitKey{
			Name: "bad-key",
			KeyConfig: &v1alpha1.KeyConfig{
				ConvergentEncryption: true,
				Derived:              false,
			},
		}
		err := svc.reconcileTransitKey(ctx, ns, user, key)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "convergent encryption requires derivation to be enabled")
		v.AssertNotCalled(t, "CreateTransitKey")
		v.AssertExpectations(t)
	})
}

func TestKeyConfigToConfigOptions(t *testing.T) {
	t.Run("nil keyConfig defaults deletionAllowed false", func(t *testing.T) {
		opts := keyConfigToConfigOptions(nil)
		if assert.NotNil(t, opts.DeletionAllowed) {
			assert.False(t, *opts.DeletionAllowed)
		}
	})
	t.Run("omitted deletionAllowed defaults false", func(t *testing.T) {
		opts := keyConfigToConfigOptions(&v1alpha1.KeyConfig{KeyType: "aes256-gcm96"})
		if assert.NotNil(t, opts.DeletionAllowed) {
			assert.False(t, *opts.DeletionAllowed)
		}
	})
	t.Run("explicit true is honored", func(t *testing.T) {
		tru := true
		opts := keyConfigToConfigOptions(&v1alpha1.KeyConfig{DeletionAllowed: &tru})
		if assert.NotNil(t, opts.DeletionAllowed) {
			assert.True(t, *opts.DeletionAllowed)
		}
	})
	t.Run("explicit false is honored", func(t *testing.T) {
		f := false
		opts := keyConfigToConfigOptions(&v1alpha1.KeyConfig{DeletionAllowed: &f})
		if assert.NotNil(t, opts.DeletionAllowed) {
			assert.False(t, *opts.DeletionAllowed)
		}
	})
}

func TestValidateTransitKeyCreateOptions(t *testing.T) {
	assert.NoError(t, validateTransitKeyCreateOptions(openbao.TransitKeyCreateOptions{}))
	assert.NoError(t, validateTransitKeyCreateOptions(openbao.TransitKeyCreateOptions{Derived: true}))
	assert.NoError(t, validateTransitKeyCreateOptions(openbao.TransitKeyCreateOptions{
		Derived:              true,
		ConvergentEncryption: true,
	}))
	err := validateTransitKeyCreateOptions(openbao.TransitKeyCreateOptions{ConvergentEncryption: true})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "convergent encryption requires derivation to be enabled")
}

func TestValidateTransitKeyConfigOptions(t *testing.T) {
	minDec := 1
	minEncLatest := 0
	minEnc2 := 2

	assert.NoError(t, validateTransitKeyConfigOptions(openbao.TransitKeyConfigOptions{
		MinDecryptionVersion: &minDec,
		MinEncryptionVersion: &minEncLatest,
	}, 2))

	assert.NoError(t, validateTransitKeyConfigOptions(openbao.TransitKeyConfigOptions{
		MinDecryptionVersion: &minDec,
		MinEncryptionVersion: &minEnc2,
	}, 2))

	err := validateTransitKeyConfigOptions(openbao.TransitKeyConfigOptions{
		MinDecryptionVersion: ptrInt(0),
	}, 2)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "minDecryptionVersion must be >= 1")

	err = validateTransitKeyConfigOptions(openbao.TransitKeyConfigOptions{
		MinDecryptionVersion: ptrInt(3),
		MinEncryptionVersion: &minEnc2,
	}, 5)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "minEncryptionVersion must be 0 (latest) or >= minDecryptionVersion")

	err = validateTransitKeyConfigOptions(openbao.TransitKeyConfigOptions{
		MinDecryptionVersion: ptrInt(5),
	}, 2)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "exceeds latest key version")
}

func ptrInt(v int) *int { return &v }

func TestGenerateCatalystPolicy(t *testing.T) {
	ns := testOpenBaoNS("acme", 1, []v1alpha1.Membership{
		{
			Name: "alice@example.com",
			Engines: []v1alpha1.Engine{
				{Type: "kv", Paths: []v1alpha1.Path{{Name: "alice-kv"}}},
				{Type: "transit", Keys: []v1alpha1.TransitKey{{Name: "k1"}}},
			},
		},
	}, v1alpha1.OpenBaoNamespaceStatus{})

	got := generateCatalystPolicy(ns)
	assert.Contains(t, got, `path "alice-kv/data/*"`)
	assert.Contains(t, got, `path "alice-kv/metadata"`)
	assert.NotContains(t, got, openbao.TransitMetadataKVMount)
	assert.Contains(t, got, generateDefaultTransitPolicy())
	assert.Contains(t, got, generateCatalystTokenManagementPolicy())
	assert.Contains(t, got, `path "auth/token/create-orphan"`)
	assert.Contains(t, got, `path "sys/policies/acl"`)

	empty := generateCatalystPolicy(testOpenBaoNS("empty", 1, nil, v1alpha1.OpenBaoNamespaceStatus{}))
	// Empty engines still get transit ACL (default mounts) + token-management ACL.
	assert.Contains(t, empty, generateDefaultTransitPolicy())
	assert.Contains(t, empty, generateCatalystTokenManagementPolicy())
}

func TestGenerateVaultxPresetPolicies(t *testing.T) {
	ns := testOpenBaoNS("acme", 1, []v1alpha1.Membership{
		{
			Name: "alice@example.com",
			Engines: []v1alpha1.Engine{
				{Type: "kv", Paths: []v1alpha1.Path{{Name: "prod"}}},
				{Type: "transit", Keys: []v1alpha1.TransitKey{{Name: "k1"}}},
			},
		},
	}, v1alpha1.OpenBaoNamespaceStatus{})

	read := generateVaultxSecretsReadPolicy(ns)
	assert.Contains(t, read, `path "prod/metadata"`)
	assert.Contains(t, read, `capabilities = ["list"]`)
	assert.Contains(t, read, `path "prod/data/*"`)
	assert.Contains(t, read, `"read"`)
	assert.NotContains(t, read, `"create"`)
	assert.NotContains(t, read, `path "prod/delete/*"`)

	admin := generateVaultxSecretsAdminPolicy(ns)
	assert.Contains(t, admin, `path "prod/data/*"`)
	assert.Contains(t, admin, `"create"`)
	assert.Contains(t, admin, `"delete"`)
	assert.Contains(t, admin, `path "prod/delete/*"`)
	assert.Contains(t, admin, `path "prod/destroy/*"`)

	keysAdmin := generateVaultxKeysAdminPolicy()
	assert.Contains(t, keysAdmin, generateDefaultTransitPolicy())
	assert.Contains(t, keysAdmin, `path "transit/keys/*"`)
	keysRead := generateVaultxKeysReadPolicy()
	assert.Contains(t, keysRead, `path "transit/encrypt/*"`)
	assert.NotContains(t, keysRead, `capabilities = ["create", "read", "update", "delete", "list"]`)

	emptyNS := testOpenBaoNS("empty", 1, nil, v1alpha1.OpenBaoNamespaceStatus{})
	assert.Equal(t, emptyMembershipPolicy, generateVaultxSecretsReadPolicy(emptyNS))
	assert.Equal(t, emptyMembershipPolicy, generateVaultxSecretsAdminPolicy(emptyNS))
}

func TestReconcileVaultxPresetPolicies_PutsAllFour(t *testing.T) {
	ctx := context.Background()
	ns := testOpenBaoNS("acme", 1, oneMemberOnePath(), v1alpha1.OpenBaoNamespaceStatus{})
	v := &mockOpenBaoVault{}
	v.On("PutPolicy", ctx, ns.Name, vaultxSecretsReadPolicy, mock.Anything).Return(nil)
	v.On("PutPolicy", ctx, ns.Name, vaultxSecretsAdminPolicy, mock.Anything).Return(nil)
	v.On("PutPolicy", ctx, ns.Name, vaultxKeysReadPolicy, mock.Anything).Return(nil)
	v.On("PutPolicy", ctx, ns.Name, vaultxKeysAdminPolicy, mock.Anything).Return(nil)
	r := &ReconcilerService{logger: zerolog.Nop(), vault: v}
	require.NoError(t, r.reconcileVaultxPresetPolicies(ctx, ns))
	v.AssertExpectations(t)
}

func TestReconcileCatalystAccess_CreatesSecret(t *testing.T) {
	ctx := context.Background()
	ns := testOpenBaoNS("acme", 1, oneMemberOnePath(), v1alpha1.OpenBaoNamespaceStatus{})
	ns.UID = "11111111-2222-3333-4444-555555555555"
	v := &mockOpenBaoVault{}
	v.On("PutPolicy", ctx, ns.Name, catalystPolicyName, mock.Anything).Return(nil)

	var createCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		assert.Equal(t, http.MethodPost, req.Method)
		assert.Equal(t, "/vaultx/"+ns.Name+"/tokens", req.URL.Path)
		assert.Equal(t, "Bearer s.root", req.Header.Get("Authorization"))
		body, _ := io.ReadAll(req.Body)
		var payload map[string]string
		require.NoError(t, json.Unmarshal(body, &payload))
		assert.Equal(t, catalystTokenDisplayName(ns.Name), payload["name"])
		assert.Equal(t, catalystPolicyName, payload["policy"])
		assert.Equal(t, catalystTokenPeriod, payload["expiry"])
		createCalls.Add(1)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"token": "s.catalyst-token"})
	}))
	defer srv.Close()

	src := fake.NewSimpleClientset()
	dest := fake.NewSimpleClientset()
	r := &ReconcilerService{
		logger:           zerolog.Nop(),
		vault:            v,
		vaultxAPIURL:     srv.URL,
		openBaoRootToken: "s.root",
		sourceClient:     src,
		destClient:       dest,
	}
	require.NoError(t, r.reconcileCatalystAccess(ctx, ns))
	assert.Equal(t, int32(1), createCalls.Load())

	sec, err := src.CoreV1().Secrets(ns.Namespace).Get(ctx, catalystTokenSecretNameSource(ns.Name), metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "s.catalyst-token", string(sec.Data[catalystTokenSecretDataKey(ns.Name)]))
	require.Len(t, sec.OwnerReferences, 1)
	assert.Equal(t, ns.UID, sec.OwnerReferences[0].UID)
	assert.Equal(t, "OpenBaoNamespace", sec.OwnerReferences[0].Kind)
	assert.Equal(t, v1alpha1.GroupVersion.String(), sec.OwnerReferences[0].APIVersion)

	destNS := networking.DestinationK8sNamespace(ns.Name)
	destSec, err := dest.CoreV1().Secrets(destNS).Get(ctx, catalystTokenSecretNameDest(ns.Name), metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "s.catalyst-token", string(destSec.Data[catalystTokenSecretDataKey(ns.Name)]))
	assert.Empty(t, destSec.OwnerReferences)
	v.AssertExpectations(t)

	// Second reconcile: policy refreshed, no new token; dest already matches → skip rewrite.
	v.On("PutPolicy", ctx, ns.Name, catalystPolicyName, mock.Anything).Return(nil)
	require.NoError(t, r.reconcileCatalystAccess(ctx, ns))
	assert.Equal(t, int32(1), createCalls.Load())
	destSec2, err := dest.CoreV1().Secrets(destNS).Get(ctx, catalystTokenSecretNameDest(ns.Name), metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "s.catalyst-token", string(destSec2.Data[catalystTokenSecretDataKey(ns.Name)]))
}

func TestReconcileCatalystAccess_CreateConflictRotates(t *testing.T) {
	ctx := context.Background()
	ns := testOpenBaoNS("acme", 1, oneMemberOnePath(), v1alpha1.OpenBaoNamespaceStatus{})
	ns.UID = "11111111-2222-3333-4444-555555555555"
	v := &mockOpenBaoVault{}
	v.On("PutPolicy", ctx, ns.Name, catalystPolicyName, mock.Anything).Return(nil)

	var createCalls, rotateCalls atomic.Int32
	tokenName := catalystTokenDisplayName(ns.Name)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		assert.Equal(t, "Bearer s.root", req.Header.Get("Authorization"))
		switch {
		case req.Method == http.MethodPost && req.URL.Path == "/vaultx/"+ns.Name+"/tokens":
			createCalls.Add(1)
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"token already present"}`))
		case req.Method == http.MethodPost && req.URL.Path == "/vaultx/"+ns.Name+"/tokens/"+tokenName+"/rotate":
			rotateCalls.Add(1)
			body, _ := io.ReadAll(req.Body)
			var payload map[string]string
			require.NoError(t, json.Unmarshal(body, &payload))
			assert.Equal(t, catalystPolicyName, payload["policy"])
			assert.Equal(t, catalystTokenPeriod, payload["expiry"])
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "s.rotated-token"})
		default:
			t.Fatalf("unexpected %s %s", req.Method, req.URL.Path)
		}
	}))
	defer srv.Close()

	// Source Secret exists but data key empty → create path → 409 → rotate.
	src := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      catalystTokenSecretNameSource(ns.Name),
			Namespace: ns.Namespace,
		},
		Data: map[string][]byte{},
	})
	dest := fake.NewSimpleClientset()
	r := &ReconcilerService{
		logger:           zerolog.Nop(),
		vault:            v,
		vaultxAPIURL:     srv.URL,
		openBaoRootToken: "s.root",
		sourceClient:     src,
		destClient:       dest,
	}
	require.NoError(t, r.reconcileCatalystAccess(ctx, ns))
	assert.Equal(t, int32(1), createCalls.Load())
	assert.Equal(t, int32(1), rotateCalls.Load())

	sec, err := src.CoreV1().Secrets(ns.Namespace).Get(ctx, catalystTokenSecretNameSource(ns.Name), metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "s.rotated-token", string(sec.Data[catalystTokenSecretDataKey(ns.Name)]))

	destNS := networking.DestinationK8sNamespace(ns.Name)
	destSec, err := dest.CoreV1().Secrets(destNS).Get(ctx, catalystTokenSecretNameDest(ns.Name), metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "s.rotated-token", string(destSec.Data[catalystTokenSecretDataKey(ns.Name)]))
}

func TestMirrorCatalystTokenToDest_SkipsWhenEqual(t *testing.T) {
	ctx := context.Background()
	opns := "acme"
	secretName := catalystTokenSecretNameDest(opns)
	dataKey := catalystTokenSecretDataKey(opns)
	destNS := networking.DestinationK8sNamespace(opns)
	dest := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: destNS},
		Data:       map[string][]byte{dataKey: []byte("s.same")},
	})
	r := &ReconcilerService{logger: zerolog.Nop(), destClient: dest}
	require.NoError(t, r.mirrorCatalystTokenToDest(ctx, opns, secretName, dataKey, "s.same", catalystTokenSecretLabels(opns)))
}

func TestMirrorCatalystTokenToDest_UpdatesWhenDifferent(t *testing.T) {
	ctx := context.Background()
	opns := "acme"
	secretName := catalystTokenSecretNameDest(opns)
	dataKey := catalystTokenSecretDataKey(opns)
	destNS := networking.DestinationK8sNamespace(opns)
	dest := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: destNS},
		Data:       map[string][]byte{dataKey: []byte("s.old")},
	})
	r := &ReconcilerService{logger: zerolog.Nop(), destClient: dest}
	require.NoError(t, r.mirrorCatalystTokenToDest(ctx, opns, secretName, dataKey, "s.new", catalystTokenSecretLabels(opns)))
	sec, err := dest.CoreV1().Secrets(destNS).Get(ctx, secretName, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "s.new", string(sec.Data[dataKey]))
}

func TestReconcileCatalystAccess_SkipWhenNoSourceClient(t *testing.T) {
	ctx := context.Background()
	ns := testOpenBaoNS("acme", 1, nil, v1alpha1.OpenBaoNamespaceStatus{})
	v := &mockOpenBaoVault{}
	r := &ReconcilerService{logger: zerolog.Nop(), vault: v}
	require.NoError(t, r.reconcileCatalystAccess(ctx, ns))
	v.AssertNotCalled(t, "PutPolicy")
}

func TestCleanupCatalystAccess_DeletesDestSecretOnly(t *testing.T) {
	ctx := context.Background()
	ns := testOpenBaoNS("acme", 1, nil, v1alpha1.OpenBaoNamespaceStatus{})
	ns.UID = "11111111-2222-3333-4444-555555555555"
	v := &mockOpenBaoVault{}

	src := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      catalystTokenSecretNameSource(ns.Name),
			Namespace: ns.Namespace,
		},
		Data: map[string][]byte{
			catalystTokenSecretDataKey(ns.Name): []byte("s.old"),
		},
	})
	destNS := networking.DestinationK8sNamespace(ns.Name)
	dest := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      catalystTokenSecretNameDest(ns.Name),
			Namespace: destNS,
		},
		Data: map[string][]byte{
			catalystTokenSecretDataKey(ns.Name): []byte("s.old"),
		},
	})
	r := &ReconcilerService{logger: zerolog.Nop(), vault: v, sourceClient: src, destClient: dest}
	require.NoError(t, r.cleanupCatalystAccess(ctx, ns))

	// Source Secret is left for Kubernetes GC via ownerReference; no OpenBao revoke.
	_, err := src.CoreV1().Secrets(ns.Namespace).Get(ctx, catalystTokenSecretNameSource(ns.Name), metav1.GetOptions{})
	require.NoError(t, err)
	v.AssertNotCalled(t, "RevokeOrphanToken")
	_, err = dest.CoreV1().Secrets(destNS).Get(ctx, catalystTokenSecretNameDest(ns.Name), metav1.GetOptions{})
	require.True(t, apierrors.IsNotFound(err))
}

func testOPNSDynamicClient(t *testing.T, names ...string) dynamic.Interface {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, v1alpha1.AddToScheme(scheme))
	objs := make([]runtime.Object, 0, len(names))
	for _, name := range names {
		objs = append(objs, &v1alpha1.OpenBaoNamespace{
			TypeMeta: metav1.TypeMeta{
				APIVersion: v1alpha1.GroupVersion.String(),
				Kind:       "OpenBaoNamespace",
			},
			ObjectMeta: metav1.ObjectMeta{
				Name:      name,
				Namespace: "default",
				UID:       types.UID("uid-" + name),
			},
		})
	}
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		openBaoNamespaceGVR: "OpenBaoNamespaceList",
	}, objs...)
}

func TestRotateAllTcxTokens_RotatesListedOPNS(t *testing.T) {
	ctx := context.Background()
	opns := "acme"
	secretNS := "default"
	tokenName := catalystTokenDisplayName(opns)

	var rotateCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		assert.Equal(t, http.MethodPost, req.Method)
		assert.Equal(t, "/vaultx/"+opns+"/tokens/"+tokenName+"/rotate", req.URL.Path)
		assert.Equal(t, "Bearer s.root", req.Header.Get("Authorization"))
		rotateCalls.Add(1)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"token": "s.bulk-rotated"})
	}))
	defer srv.Close()

	src := fake.NewSimpleClientset()
	dest := fake.NewSimpleClientset()
	r := &ReconcilerService{
		logger:           zerolog.Nop(),
		vaultxAPIURL:     srv.URL,
		openBaoRootToken: "s.root",
		sourceClient:     src,
		sourceDyn:        testOPNSDynamicClient(t, opns),
		destClient:       dest,
	}
	result := r.RotateAllTcxTokens(ctx)
	require.Empty(t, result.Errors, "errors: %v", result.Errors)
	assert.Equal(t, 1, result.Rotated)
	assert.Equal(t, 0, result.Failed)
	assert.Equal(t, int32(1), rotateCalls.Load())

	sec, err := src.CoreV1().Secrets(secretNS).Get(ctx, catalystTokenSecretNameSource(opns), metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "s.bulk-rotated", string(sec.Data[catalystTokenSecretDataKey(opns)]))

	destNS := networking.DestinationK8sNamespace(opns)
	destSec, err := dest.CoreV1().Secrets(destNS).Get(ctx, catalystTokenSecretNameDest(opns), metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "s.bulk-rotated", string(destSec.Data[catalystTokenSecretDataKey(opns)]))
}

func TestRotateAllTcxTokens_ContinuesAfterFailure(t *testing.T) {
	ctx := context.Background()
	var goodRotates atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.Contains(req.URL.Path, "/bad/") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"boom"}`))
			return
		}
		goodRotates.Add(1)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"token": "s.good"})
	}))
	defer srv.Close()

	r := &ReconcilerService{
		logger:           zerolog.Nop(),
		vaultxAPIURL:     srv.URL,
		openBaoRootToken: "s.root",
		sourceClient:     fake.NewSimpleClientset(),
		sourceDyn:        testOPNSDynamicClient(t, "bad", "good"),
		destClient:       fake.NewSimpleClientset(),
	}
	result := r.RotateAllTcxTokens(ctx)
	assert.Equal(t, 1, result.Rotated)
	assert.Equal(t, 1, result.Failed)
	assert.Len(t, result.Errors, 1)
	assert.Equal(t, int32(1), goodRotates.Load())
}
