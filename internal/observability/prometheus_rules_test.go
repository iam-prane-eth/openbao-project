package observability

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	v1alpha1 "openbao-project/pkg/apis/openbao-project/v1alpha1"

	"github.com/rs/zerolog"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
)

var _ PrometheusRecordingRules = (*PrometheusRuleManager)(nil)

const testPrometheusRuleNS = "tcl-monitoring"

func testPrometheusDynamicClient(objects ...runtime.Object) *dynamicfake.FakeDynamicClient {
	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		prometheusRuleGVR: "PrometheusRuleList",
	}
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, objects...)
}

func testUnstructuredPrometheusRule(t *testing.T, name string) *unstructured.Unstructured {
	t.Helper()
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(schema.GroupVersionKind{
		Group:   prometheusRuleGVR.Group,
		Version: prometheusRuleGVR.Version,
		Kind:    prometheusRuleKind,
	})
	u.SetName(name)
	u.SetNamespace(testPrometheusRuleNS)
	return u
}

func TestMetricSuffix(t *testing.T) {
	got := metricSuffix("my-ns", "kv-path")
	want := "my-ns_kv-path"
	if got != want {
		t.Errorf("metricSuffix() = %q, want %q", got, want)
	}
}

func TestDesiredKVPaths(t *testing.T) {
	ob := &v1alpha1.OpenBaoNamespace{
		Spec: v1alpha1.OpenBaoNamespaceSpec{
			Memberships: []v1alpha1.Membership{
				{
					Engines: []v1alpha1.Engine{
						{Paths: []v1alpha1.Path{{Name: "a"}, {Name: "b"}}},
					},
				},
			},
		},
	}
	got := desiredKVPaths(ob)
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2", len(got))
	}
	if _, ok := got["a"]; !ok {
		t.Error("missing path a")
	}
	if _, ok := got["b"]; !ok {
		t.Error("missing path b")
	}
}

func TestIntersectKVPaths(t *testing.T) {
	got := intersectKVPaths(
		map[string]struct{}{"a": {}, "b": {}, "c": {}},
		map[string]struct{}{"b": {}, "c": {}, "d": {}},
	)
	want := []string{"b", "c"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i, path := range want {
		if got[i] != path {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestPrometheusRuleManager_ruleNames(t *testing.T) {
	m := &PrometheusRuleManager{}
	if got := m.vaultxRuleName("MyNS"); got != "vaultx-myns" {
		t.Errorf("vaultxRuleName = %q", got)
	}
	if got := m.activeSecretsGroupName("MyNS"); got != "vaultx.billing.activesecrets.myns" {
		t.Errorf("activeSecretsGroupName = %q", got)
	}
	if got := m.apiHitsGroupName("MyNS"); got != "vaultx.billing.apihits.myns" {
		t.Errorf("apiHitsGroupName = %q", got)
	}
	if got := m.billingSnapshotGroupName("MyNS"); got != "vaultx.billing.apihits.myns.snapshot" {
		t.Errorf("billingSnapshotGroupName = %q", got)
	}
	if got := m.billingDeltaGroupName("MyNS"); got != "vaultx.billing.apihits.myns.delta" {
		t.Errorf("billingDeltaGroupName = %q", got)
	}
	if got := m.activeSecretsRecordName("aistudiodev"); got != "vaultx:secretmanager_active_secrets:aistudiodev:sum1h" {
		t.Errorf("activeSecretsRecordName = %q", got)
	}
	if got := m.billingCurrentRecordName("customerdemo", "dev"); got != "vaultx:billing_apihits:customerdemo_dev:current" {
		t.Errorf("billingCurrentRecordName = %q", got)
	}
	if got := m.billingDelta10sRecordName("customerdemo", "dev"); got != "vaultx:billing_apihits:customerdemo_dev:delta10s" {
		t.Errorf("billingDelta10sRecordName = %q", got)
	}
	if got := m.apiHitsKVRecordName("customerdemo", "dev"); got != "vaultx:secretmanager_api_hits:customerdemo_dev:delta1h" {
		t.Errorf("apiHitsKVRecordName = %q", got)
	}
	if got := m.apiHitsKMSRecordName("customerdemo"); got != "vaultx:kms_api_hits:customerdemo:delta1h" {
		t.Errorf("apiHitsKMSRecordName = %q", got)
	}
}

func TestPrometheusRuleManager_prometheusRuleExists(t *testing.T) {
	ctx := context.Background()
	name := "vaultx-testns"
	u := testUnstructuredPrometheusRule(t, name)

	m := &PrometheusRuleManager{
		Logger:    zerolog.Nop(),
		Dync:      testPrometheusDynamicClient(u),
		Namespace: testPrometheusRuleNS,
	}

	exists, err := m.prometheusRuleExists(ctx, name)
	if err != nil || !exists {
		t.Fatalf("exists = %v, err = %v", exists, err)
	}

	exists, err = m.prometheusRuleExists(ctx, "does-not-exist")
	if err != nil || exists {
		t.Fatalf("exists = %v, err = %v", exists, err)
	}
}

func TestPrometheusRuleManager_ReviewRecordingRuleCases(t *testing.T) {
	ctx := context.Background()

	t.Run("vaultx rule already up to date", func(t *testing.T) {
		ob := &v1alpha1.OpenBaoNamespace{
			ObjectMeta: metav1.ObjectMeta{Name: "both-exist-ns"},
			Spec: v1alpha1.OpenBaoNamespaceSpec{
				Memberships: []v1alpha1.Membership{
					{Engines: []v1alpha1.Engine{{Paths: []v1alpha1.Path{{Name: "kv1"}}}}},
				},
			},
		}
		m := &PrometheusRuleManager{
			Logger:    zerolog.Nop(),
			Namespace: testPrometheusRuleNS,
			listKVPathsHook: func(context.Context, string) (map[string]struct{}, error) {
				return map[string]struct{}{"kv1": {}}, nil
			},
		}
		desired := m.buildVaultxRule(ob.Name, []string{"kv1"})
		m.Dync = testPrometheusDynamicClient(desired)

		if err := m.Reconcile(ctx, ob); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}

		list, err := m.Dync.Resource(prometheusRuleGVR).Namespace(testPrometheusRuleNS).List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(list.Items) != 1 {
			t.Fatalf("expected exactly 1 PrometheusRule in namespace, got %d", len(list.Items))
		}
	})

	t.Run("cleanup removes vaultx rule", func(t *testing.T) {
		ob := &v1alpha1.OpenBaoNamespace{ObjectMeta: metav1.ObjectMeta{Name: "delete-both-ns"}}
		mgr := &PrometheusRuleManager{}
		vaultx := testUnstructuredPrometheusRule(t, mgr.vaultxRuleName(ob.Name))
		m := &PrometheusRuleManager{
			Logger:    zerolog.Nop(),
			Dync:      testPrometheusDynamicClient(vaultx),
			Namespace: testPrometheusRuleNS,
		}
		if err := m.Cleanup(ctx, ob); err != nil {
			t.Fatal(err)
		}
		_, err := m.Dync.Resource(prometheusRuleGVR).Namespace(testPrometheusRuleNS).Get(ctx, vaultx.GetName(), metav1.GetOptions{})
		if err == nil {
			t.Errorf("recording rule %q should have been deleted", vaultx.GetName())
		}
	})
}

func TestPrometheusRuleManager_deletePrometheusRule_notFoundIsOK(t *testing.T) {
	ctx := context.Background()
	m := &PrometheusRuleManager{
		Logger:    zerolog.Nop(),
		Dync:      testPrometheusDynamicClient(),
		Namespace: testPrometheusRuleNS,
	}
	if err := m.deletePrometheusRule(ctx, "missing"); err != nil {
		t.Fatal(err)
	}
}

func TestPrometheusRuleManager_Reconcile_createsVaultxRule(t *testing.T) {
	ctx := context.Background()
	ob := &v1alpha1.OpenBaoNamespace{
		ObjectMeta: metav1.ObjectMeta{Name: "recon-ns"},
		Spec: v1alpha1.OpenBaoNamespaceSpec{
			Memberships: []v1alpha1.Membership{
				{
					Engines: []v1alpha1.Engine{
						{Paths: []v1alpha1.Path{{Name: "kv1"}}},
					},
				},
			},
		},
	}

	m := &PrometheusRuleManager{
		Logger:    zerolog.Nop(),
		Dync:      testPrometheusDynamicClient(),
		Namespace: testPrometheusRuleNS,
		listKVPathsHook: func(ctx context.Context, obNamespace string) (map[string]struct{}, error) {
			if obNamespace != ob.Name {
				t.Errorf("namespace %q", obNamespace)
			}
			return map[string]struct{}{"kv1": {}}, nil
		},
	}

	if err := m.Reconcile(ctx, ob); err != nil {
		t.Fatal(err)
	}

	ruleName := m.vaultxRuleName(ob.Name)
	obj, err := m.Dync.Resource(prometheusRuleGVR).Namespace(testPrometheusRuleNS).Get(ctx, ruleName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("vaultx rule: %v", err)
	}
	ruleJSON, _ := json.Marshal(obj.Object)
	sRule := string(ruleJSON)
	if !strings.Contains(sRule, "vaultx:secretmanager_active_secrets:"+ob.Name+":sum1h") {
		t.Errorf("vaultx rule JSON should contain active-secrets metric: %s", sRule)
	}
	if !strings.Contains(sRule, "vaultx:secretmanager_api_hits:"+metricSuffix(ob.Name, "kv1")+":delta1h") {
		t.Errorf("vaultx rule JSON should contain api-hits metric: %s", sRule)
	}
	if !strings.Contains(sRule, "vaultx:kms_api_hits:"+strings.ToLower(ob.Name)+":delta1h") {
		t.Errorf("vaultx rule JSON should contain kms api-hits metric: %s", sRule)
	}
	if !strings.Contains(sRule, "vaultx:billing_apihits:"+metricSuffix(ob.Name, "kv1")+":current") {
		t.Errorf("vaultx rule JSON should contain billing snapshot metric: %s", sRule)
	}
	if !strings.Contains(sRule, "vaultx:billing_apihits:"+metricSuffix(ob.Name, "kv1")+":delta10s") {
		t.Errorf("vaultx rule JSON should contain billing delta metric: %s", sRule)
	}
	if !strings.Contains(sRule, m.billingSnapshotGroupName(ob.Name)) {
		t.Errorf("vaultx rule JSON should contain snapshot group: %s", sRule)
	}
	if !strings.Contains(sRule, m.billingDeltaGroupName(ob.Name)) {
		t.Errorf("vaultx rule JSON should contain delta group: %s", sRule)
	}
	if !strings.Contains(sRule, m.activeSecretsGroupName(ob.Name)) {
		t.Errorf("vaultx rule JSON should contain active-secrets group: %s", sRule)
	}
	if !strings.Contains(sRule, m.apiHitsGroupName(ob.Name)) {
		t.Errorf("vaultx rule JSON should contain api-hits group: %s", sRule)
	}
	if !strings.Contains(sRule, "unless on (exported_namespace, operation, key, key_type, instance, pod)") {
		t.Errorf("vaultx rule JSON should use logical labels for KMS unless: %s", sRule)
	}
	if !strings.Contains(sRule, "or\\n  (") {
		t.Errorf("vaultx rule JSON should include KMS max-min fallback or branch: %s", sRule)
	}

	suffix := metricSuffix(ob.Name, "kv1")
	if !strings.Contains(sRule, "vault_route_(read|create|update|delete)_"+suffix+"__count") {
		t.Errorf("vaultx rule JSON missing vault_route snapshot pattern for %q", suffix)
	}

	if err := m.Reconcile(ctx, ob); err != nil {
		t.Fatal(err)
	}
}

// OpenBaoNamespace with two KV paths → PrometheusRule includes both path records + KMS.
func TestPrometheusRuleManager_Reconcile_openBaoNamespaceCreated_expectedPrometheusRule(t *testing.T) {
	ctx := context.Background()
	ob := &v1alpha1.OpenBaoNamespace{
		ObjectMeta: metav1.ObjectMeta{Name: "finance"},
		Spec: v1alpha1.OpenBaoNamespaceSpec{
			Memberships: []v1alpha1.Membership{
				{
					Engines: []v1alpha1.Engine{
						{
							Type:  "kv",
							Paths: []v1alpha1.Path{{Name: "secret"}, {Name: "appdata"}},
						},
						{Type: "transit"},
					},
				},
			},
		},
	}
	m := &PrometheusRuleManager{
		Logger:    zerolog.Nop(),
		Dync:      testPrometheusDynamicClient(),
		Namespace: testPrometheusRuleNS,
		listKVPathsHook: func(context.Context, string) (map[string]struct{}, error) {
			return map[string]struct{}{"secret": {}, "appdata": {}}, nil
		},
	}

	if err := m.Reconcile(ctx, ob); err != nil {
		t.Fatal(err)
	}

	obj, err := m.Dync.Resource(prometheusRuleGVR).Namespace(testPrometheusRuleNS).Get(ctx, "vaultx-finance", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected PrometheusRule vaultx-finance: %v", err)
	}
	s := mustRuleJSON(t, obj)
	for _, want := range []string{
		"vaultx:secretmanager_active_secrets:finance:sum1h",
		"vaultx:secretmanager_api_hits:finance_secret:delta1h",
		"vaultx:secretmanager_api_hits:finance_appdata:delta1h",
		"vaultx:kms_api_hits:finance:delta1h",
		"vaultx.billing.activesecrets.finance",
		"vaultx.billing.apihits.finance.snapshot",
		"vaultx.billing.apihits.finance.delta",
		"vaultx.billing.apihits.finance",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("created PrometheusRule missing %q\n%s", want, s)
		}
	}
}

// One path removed from CR → PrometheusRule updated: removed path record gone, other path + KMS kept.
func TestPrometheusRuleManager_Reconcile_pathRemoved_updatesPrometheusRule(t *testing.T) {
	ctx := context.Background()
	ns := "finance"
	m := &PrometheusRuleManager{
		Logger:    zerolog.Nop(),
		Namespace: testPrometheusRuleNS,
	}

	initial := m.buildVaultxRule(ns, []string{"secret", "appdata"})
	m.Dync = testPrometheusDynamicClient(initial)

	ob := &v1alpha1.OpenBaoNamespace{
		ObjectMeta: metav1.ObjectMeta{Name: ns},
		Spec: v1alpha1.OpenBaoNamespaceSpec{
			Memberships: []v1alpha1.Membership{
				{
					Engines: []v1alpha1.Engine{
						{
							Type:  "kv",
							Paths: []v1alpha1.Path{{Name: "secret"}}, // appdata removed from CR
						},
					},
				},
			},
		},
	}
	m.listKVPathsHook = func(context.Context, string) (map[string]struct{}, error) {
		// OpenBao may still have the mount briefly; intersect with CR drops appdata.
		return map[string]struct{}{"secret": {}, "appdata": {}}, nil
	}

	if err := m.Reconcile(ctx, ob); err != nil {
		t.Fatal(err)
	}

	obj, err := m.Dync.Resource(prometheusRuleGVR).Namespace(testPrometheusRuleNS).Get(ctx, "vaultx-finance", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	s := mustRuleJSON(t, obj)
	if !strings.Contains(s, "vaultx:secretmanager_api_hits:finance_secret:delta1h") {
		t.Errorf("expected remaining path record still present\n%s", s)
	}
	if strings.Contains(s, "vaultx:secretmanager_api_hits:finance_appdata:delta1h") {
		t.Errorf("removed path record should be gone from PrometheusRule\n%s", s)
	}
	if !strings.Contains(s, "vaultx:kms_api_hits:finance:delta1h") {
		t.Errorf("KMS record should remain after path removal\n%s", s)
	}
	if !strings.Contains(s, "vaultx:secretmanager_active_secrets:finance:sum1h") {
		t.Errorf("active-secrets record should remain\n%s", s)
	}
}

// Path only in CR (not mounted in OpenBao yet) is excluded until both sides agree.
func TestPrometheusRuleManager_Reconcile_pathOnlyInCR_notInPrometheusRule(t *testing.T) {
	ctx := context.Background()
	ob := &v1alpha1.OpenBaoNamespace{
		ObjectMeta: metav1.ObjectMeta{Name: "finance"},
		Spec: v1alpha1.OpenBaoNamespaceSpec{
			Memberships: []v1alpha1.Membership{
				{Engines: []v1alpha1.Engine{{Type: "kv", Paths: []v1alpha1.Path{{Name: "secret"}, {Name: "pending"}}}}},
			},
		},
	}
	m := &PrometheusRuleManager{
		Logger:    zerolog.Nop(),
		Dync:      testPrometheusDynamicClient(),
		Namespace: testPrometheusRuleNS,
		listKVPathsHook: func(context.Context, string) (map[string]struct{}, error) {
			return map[string]struct{}{"secret": {}}, nil // pending not mounted yet
		},
	}
	if err := m.Reconcile(ctx, ob); err != nil {
		t.Fatal(err)
	}
	obj, err := m.Dync.Resource(prometheusRuleGVR).Namespace(testPrometheusRuleNS).Get(ctx, "vaultx-finance", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	s := mustRuleJSON(t, obj)
	if !strings.Contains(s, "vaultx:secretmanager_api_hits:finance_secret:delta1h") {
		t.Errorf("mounted path should be in rule\n%s", s)
	}
	if strings.Contains(s, "vaultx:secretmanager_api_hits:finance_pending:delta1h") {
		t.Errorf("CR-only path should not be in rule until OpenBao has the mount\n%s", s)
	}
}

func mustRuleJSON(t *testing.T, obj *unstructured.Unstructured) string {
	t.Helper()
	b, err := json.Marshal(obj.Object)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestPrometheusRuleManager_Reconcile_listKVPathsError(t *testing.T) {
	ctx := context.Background()
	ob := &v1alpha1.OpenBaoNamespace{ObjectMeta: metav1.ObjectMeta{Name: "err-ns"}}
	boom := errors.New("vault down")
	m := &PrometheusRuleManager{
		Logger:          zerolog.Nop(),
		Dync:            testPrometheusDynamicClient(),
		Namespace:       testPrometheusRuleNS,
		listKVPathsHook: func(context.Context, string) (map[string]struct{}, error) { return nil, boom },
	}
	err := m.Reconcile(ctx, ob)
	if err == nil || !strings.Contains(err.Error(), "vault down") {
		t.Fatalf("err = %v", err)
	}
}
