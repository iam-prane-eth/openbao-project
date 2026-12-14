package observability

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	v1alpha1 "openbao-project/pkg/apis/openbao-project/v1alpha1"

	"github.com/rs/zerolog"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const (
	testTargetNS     = "tcl-monitoring"
	testTemplateNS   = "metacontroller"
	testTemplateName = "openbao-project-dashboard-template"
	testOpenbaoSvc   = "openbao-svc"
)

func newTestDashboardManager(k8s kubernetes.Interface) *DashboardManager {
	return newTestDashboardManagerSplit(k8s, k8s)
}

func newTestDashboardManagerSplit(destK8s, templateK8s kubernetes.Interface) *DashboardManager {
	return &DashboardManager{
		logger:            zerolog.Nop(),
		k8sClient:         destK8s,
		templateK8sClient: templateK8s,
		TemplateName:      testTemplateName,
		TemplateNamespace: testTemplateNS,
		TargetNamespace:   testTargetNS,
		OpenbaoSvc:        testOpenbaoSvc,
	}
}

func newTestDashboardManagerWithSuffix(k8s kubernetes.Interface, suffix string) *DashboardManager {
	return &DashboardManager{
		logger:            zerolog.Nop(),
		k8sClient:         k8s,
		templateK8sClient: k8s,
		TemplateName:      testTemplateName,
		TemplateNamespace: testTemplateNS,
		TargetNamespace:   testTargetNS,
		OpenbaoSvc:        testOpenbaoSvc,
		CMSuffix:          suffix,
	}
}

func testTemplateCM() *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testTemplateName,
			Namespace: testTemplateNS,
		},
		Data: map[string]string{
			"template": `{"title": "$OPENBAO_NAMESPACE via $OPENBAO_SERVICE", "uid": "$UUID"}`,
			"labels":   "grafana_dashboard: \"1\"\n",
		},
	}
}

func testOBNamespace(name string) *v1alpha1.OpenBaoNamespace {
	return &v1alpha1.OpenBaoNamespace{
		ObjectMeta: metav1.ObjectMeta{Name: name},
	}
}

// buildConfigMapName: vaultx-<ns>-dashboard.
func TestBuildConfigMapName(t *testing.T) {
	m := &DashboardManager{}
	tests := []struct {
		nsName string
		want   string
	}{
		{"test-ns", "vaultx-test-ns-dashboard"},
		{"my-project", "vaultx-my-project-dashboard"},
		{"team-alpha", "vaultx-team-alpha-dashboard"},
		{"", "vaultx--dashboard"},
	}
	for _, tc := range tests {
		t.Run(tc.nsName, func(t *testing.T) {
			ob := testOBNamespace(tc.nsName)
			got := m.buildConfigMapName(ob)
			if got != tc.want {
				t.Errorf("buildConfigMapName(%q) = %q, want %q", tc.nsName, got, tc.want)
			}
		})
	}
}

// buildDashboard: template substitution, JSON dash key, labels.
func TestBuildDashboard(t *testing.T) {
	m := newTestDashboardManager(fake.NewSimpleClientset())
	ob := testOBNamespace("team-alpha")
	tpl := testTemplateCM()

	cm, err := m.buildDashboard(tpl, ob)
	if err != nil {
		t.Fatalf("buildDashboard() error = %v", err)
	}
	if cm == nil {
		t.Fatal("buildDashboard() returned nil ConfigMap")
	}
	if cm.Namespace != testTargetNS {
		t.Errorf("Namespace = %q, want %q", cm.Namespace, testTargetNS)
	}
	wantName := "vaultx-team-alpha-dashboard"
	if cm.Name != wantName {
		t.Errorf("Name = %q, want %q", cm.Name, wantName)
	}
	if _, ok := cm.Labels["grafana_dashboard"]; !ok {
		t.Error("expected label grafana_dashboard to be set from template")
	}

	key := "vaultx-team-alpha-dashboard.json"
	dashData, ok := cm.Data[key]
	if !ok {
		t.Fatalf("expected data key %q not found", key)
	}
	if !strings.Contains(dashData, "team-alpha") {
		t.Errorf("dashboard data should contain namespace name 'team-alpha', got: %s", dashData)
	}
	if !strings.Contains(dashData, testOpenbaoSvc) {
		t.Errorf("dashboard data should contain service name %q", testOpenbaoSvc)
	}
	if strings.Contains(dashData, "$UUID") {
		t.Error("dashboard data should not contain the literal $UUID placeholder after substitution")
	}
	if strings.Contains(dashData, "$OPENBAO_NAMESPACE") {
		t.Error("dashboard data should not contain the literal $OPENBAO_NAMESPACE placeholder after substitution")
	}
	if !json.Valid([]byte(dashData)) {
		t.Fatalf("dashboard data should be valid JSON, got %q", dashData)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(dashData), &parsed); err != nil {
		t.Fatalf("json.Unmarshal dashboard data: %v", err)
	}
	if parsed["title"] != "team-alpha via "+testOpenbaoSvc {
		t.Errorf("title = %v, want %q", parsed["title"], "team-alpha via "+testOpenbaoSvc)
	}
	uid, ok := parsed["uid"].(string)
	if !ok || uid == "" {
		t.Errorf("uid = %v, want non-empty string", parsed["uid"])
	}
}

// buildDashboard: invalid labels YAML → error.
func TestBuildDashboard_InvalidLabels(t *testing.T) {
	m := newTestDashboardManager(fake.NewSimpleClientset())
	ob := testOBNamespace("test")
	tpl := &corev1.ConfigMap{
		Data: map[string]string{
			"template": "{}",
			"labels": "- item1\n- item2\n", // invalid labels shape for map[string]string
		},
	}

	_, err := m.buildDashboard(tpl, ob)
	if err == nil {
		t.Error("buildDashboard() with non-map labels YAML should return an error")
	}
}

// dashboardExists: missing CM, existing CM, API error.
func TestDashboardExists(t *testing.T) {
	ctx := context.Background()
	ob := testOBNamespace("my-ns")

	t.Run("returns false when CM does not exist", func(t *testing.T) {
		m := newTestDashboardManager(fake.NewSimpleClientset())
		exists, err := m.dashboardExists(ctx, ob)
		if err != nil {
			t.Fatalf("dashboardExists() error = %v", err)
		}
		if exists {
			t.Error("dashboardExists() = true, want false for non-existent CM")
		}
	})

	t.Run("returns true when CM exists", func(t *testing.T) {
		existingCM := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "vaultx-my-ns-dashboard",
				Namespace: testTargetNS,
			},
		}
		m := newTestDashboardManager(fake.NewSimpleClientset(existingCM))
		exists, err := m.dashboardExists(ctx, ob)
		if err != nil {
			t.Fatalf("dashboardExists() error = %v", err)
		}
		if !exists {
			t.Error("dashboardExists() = false, want true for existing CM")
		}
	})

	t.Run("returns error when API returns non-NotFound failure", func(t *testing.T) {
		cs := fake.NewSimpleClientset()
		cs.Fake.PrependReactor("get", "configmaps", func(action k8stesting.Action) (bool, runtime.Object, error) {
			if action.GetNamespace() == testTargetNS {
				return true, nil, errors.New("apiserver unavailable")
			}
			return false, nil, nil
		})
		m := newTestDashboardManager(cs)
		_, err := m.dashboardExists(ctx, ob)
		if err == nil {
			t.Fatal("dashboardExists() err = nil, want apiserver error")
		}
		if !strings.Contains(err.Error(), "apiserver unavailable") {
			t.Errorf("error = %v, want substring apiserver unavailable", err)
		}
	})
}

// Dashboard create path when target ConfigMap does not exist.
func TestDashboard_CreateWhenNotExists(t *testing.T) {
	ctx := context.Background()
	fakeClient := fake.NewSimpleClientset(testTemplateCM())
	m := newTestDashboardManager(fakeClient)
	ob := testOBNamespace("new-ns")

	if err := m.Dashboard(ctx, ob); err != nil {
		t.Fatalf("Dashboard() error = %v", err)
	}

	cmName := m.buildConfigMapName(ob)
	cm, err := fakeClient.CoreV1().ConfigMaps(testTargetNS).Get(ctx, cmName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("ConfigMap %q not found after Dashboard(): %v", cmName, err)
	}
	if cm.Name != cmName {
		t.Errorf("ConfigMap name = %q, want %q", cm.Name, cmName)
	}
	expectedKey := "vaultx-new-ns-dashboard.json"
	dashData, ok := cm.Data[expectedKey]
	if !ok {
		t.Errorf("created ConfigMap missing expected data key %q", expectedKey)
	}
	if !json.Valid([]byte(dashData)) {
		t.Errorf("created dashboard JSON is invalid: %q", dashData)
	}
	if len(cm.Data) != 1 {
		t.Errorf("created ConfigMap data keys = %d, want exactly 1", len(cm.Data))
	}
}

// Dashboard update replaces ConfigMap Data (no merge with stale keys).
func TestDashboard_UpdateWhenExists(t *testing.T) {
	ctx := context.Background()
	ob := testOBNamespace("existing-ns")
	existingCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "vaultx-existing-ns-dashboard",
			Namespace: testTargetNS,
		},
		Data: map[string]string{"stale-key": "stale-value"},
	}
	fakeClient := fake.NewSimpleClientset(testTemplateCM(), existingCM)
	m := newTestDashboardManager(fakeClient)

	if err := m.Dashboard(ctx, ob); err != nil {
		t.Fatalf("Dashboard() update error = %v", err)
	}

	cmName := m.buildConfigMapName(ob)
	cm, err := fakeClient.CoreV1().ConfigMaps(testTargetNS).Get(ctx, cmName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("ConfigMap %q not found after update: %v", cmName, err)
	}

	expectedKey := "vaultx-existing-ns-dashboard.json"
	dashData, ok := cm.Data[expectedKey]
	if !ok {
		t.Errorf("updated ConfigMap is missing expected data key %q", expectedKey)
	}
	if !json.Valid([]byte(dashData)) {
		t.Errorf("updated dashboard JSON is invalid: %q", dashData)
	}
	if len(cm.Data) != 1 {
		t.Errorf("updated ConfigMap data keys = %d, want exactly 1", len(cm.Data))
	}

	// Update must replace Data entirely (stale-key must not remain).
	if _, ok := cm.Data["stale-key"]; ok {
		t.Error("updated ConfigMap still contains stale-key; update should have replaced the data map, not merged it")
	}
}

// Cleanup: delete CM, NotFound OK, delete API error.
func TestDashboardCleanup(t *testing.T) {
	ctx := context.Background()
	ob := testOBNamespace("cleanup-ns")

	t.Run("deletes existing CM", func(t *testing.T) {
		existingCM := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "vaultx-cleanup-ns-dashboard",
				Namespace: testTargetNS,
			},
		}
		fakeClient := fake.NewSimpleClientset(existingCM)
		m := newTestDashboardManager(fakeClient)

		if err := m.Cleanup(ctx, ob); err != nil {
			t.Fatalf("Cleanup() error = %v", err)
		}

		cmName := m.buildConfigMapName(ob)
		_, err := fakeClient.CoreV1().ConfigMaps(testTargetNS).Get(ctx, cmName, metav1.GetOptions{})
		if err == nil {
			t.Error("ConfigMap should have been deleted after Cleanup()")
		}
	})

	t.Run("no error when CM does not exist", func(t *testing.T) {
		fakeClient := fake.NewSimpleClientset()
		m := newTestDashboardManager(fakeClient)

		if err := m.Cleanup(ctx, ob); err != nil {
			t.Fatalf("Cleanup() returned unexpected error when CM doesn't exist: %v", err)
		}
	})

	t.Run("returns error on non-NotFound API failure", func(t *testing.T) {
		cs := fake.NewSimpleClientset()
		cs.Fake.PrependReactor("delete", "configmaps", func(action k8stesting.Action) (bool, runtime.Object, error) {
			if action.GetNamespace() == testTargetNS {
				return true, nil, errors.New("delete apiserver error")
			}
			return false, nil, nil
		})
		m := newTestDashboardManager(cs)
		if err := m.Cleanup(ctx, ob); err == nil {
			t.Fatal("Cleanup() should return error when delete API returns a non-NotFound error")
		} else if !strings.Contains(err.Error(), "failed to delete dashboard") {
			t.Errorf("error = %v, want substring 'failed to delete dashboard'", err)
		}
	})
}

// Dashboard create path: missing template ConfigMap → failed reading template.
func TestDashboard_MissingTemplate(t *testing.T) {
	ctx := context.Background()
	fakeClient := fake.NewSimpleClientset()
	m := newTestDashboardManager(fakeClient)
	ob := testOBNamespace("some-ns")

	err := m.Dashboard(ctx, ob)
	if err == nil {
		t.Fatal("Dashboard() should return an error when the template ConfigMap is missing")
	}
	if !strings.Contains(err.Error(), "failed reading template") {
		t.Errorf("expected error to contain 'failed reading template', got: %v", err)
	}
}

// buildDashboard with missing template/labels keys: empty strings, no error.
func TestBuildDashboard_MissingKeys(t *testing.T) {
	m := newTestDashboardManager(fake.NewSimpleClientset())
	ob := testOBNamespace("test-ns")

	t.Run("absent template key produces empty dashboard content", func(t *testing.T) {
		tpl := &corev1.ConfigMap{
			Data: map[string]string{
				"labels": "grafana_dashboard: \"1\"\n",
			},
		}
		cm, err := m.buildDashboard(tpl, ob)
		if err != nil {
			t.Fatalf("buildDashboard() should not error when template key is absent, got: %v", err)
		}
		key := "vaultx-test-ns-dashboard.json"
		if dashData := cm.Data[key]; dashData != "" {
			t.Errorf("expected empty dashboard content when template key is absent, got: %q", dashData)
		}
	})

	t.Run("absent labels key produces empty labels map without error", func(t *testing.T) {
		tpl := &corev1.ConfigMap{
			Data: map[string]string{
				"template": `{"title": "test"}`,
			},
		}
		cm, err := m.buildDashboard(tpl, ob)
		if err != nil {
			t.Fatalf("buildDashboard() should not error when labels key is absent, got: %v", err)
		}
		if len(cm.Labels) != 0 {
			t.Errorf("expected empty labels map when labels key is absent, got: %v", cm.Labels)
		}
	})

	t.Run("both keys absent — no error, empty data and labels", func(t *testing.T) {
		tpl := &corev1.ConfigMap{Data: map[string]string{}}
		cm, err := m.buildDashboard(tpl, ob)
		if err != nil {
			t.Fatalf("buildDashboard() with empty template Data should not error, got: %v", err)
		}
		if cm == nil {
			t.Fatal("buildDashboard() returned nil ConfigMap")
		}
	})
}

// NewDashbordManager wires config onto DashboardManager.
func TestNewDashboardManager(t *testing.T) {
	cfg := DashboardManager{
		TemplateName:      "my-template",
		TemplateNamespace: "template-ns",
		TargetNamespace:   "target-ns",
		OpenbaoSvc:        "my-svc",
	}
	fakeClient := fake.NewSimpleClientset()

	m := NewDashbordManager(zerolog.Nop(), fakeClient, fakeClient, cfg)

	if m == nil {
		t.Fatal("NewDashbordManager() returned nil")
	}
	if m.TemplateName != "my-template" {
		t.Errorf("TemplateName = %q, want my-template", m.TemplateName)
	}
	if m.TemplateNamespace != "template-ns" {
		t.Errorf("TemplateNamespace = %q, want template-ns", m.TemplateNamespace)
	}
	if m.TargetNamespace != "target-ns" {
		t.Errorf("TargetNamespace = %q, want target-ns", m.TargetNamespace)
	}
	if m.OpenbaoSvc != "my-svc" {
		t.Errorf("OpenbaoSvc = %q, want my-svc", m.OpenbaoSvc)
	}
}

// Dashboard: create ConfigMap API failure → wrapped error.
func TestDashboard_CreateAPIError(t *testing.T) {
	ctx := context.Background()
	cs := fake.NewSimpleClientset(testTemplateCM())
	cs.Fake.PrependReactor("create", "configmaps", func(_ k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("apiserver create error")
	})
	m := newTestDashboardManager(cs)
	ob := testOBNamespace("fail-create")

	err := m.Dashboard(ctx, ob)
	if err == nil {
		t.Fatal("Dashboard() should return error when ConfigMap create API fails")
	}
	if !strings.Contains(err.Error(), "create dashboard CM") {
		t.Errorf("error = %v, want substring 'create dashboard CM'", err)
	}
}

// Dashboard: update ConfigMap API failure → wrapped error.
func TestDashboard_UpdateAPIError(t *testing.T) {
	ctx := context.Background()
	ob := testOBNamespace("fail-update")
	existingCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "vaultx-fail-update-dashboard",
			Namespace: testTargetNS,
		},
	}
	cs := fake.NewSimpleClientset(testTemplateCM(), existingCM)
	cs.Fake.PrependReactor("update", "configmaps", func(_ k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("apiserver update error")
	})
	m := newTestDashboardManager(cs)

	err := m.Dashboard(ctx, ob)
	if err == nil {
		t.Fatal("Dashboard() should return error when ConfigMap update API fails")
	}
	if !strings.Contains(err.Error(), "update dashboard CM") {
		t.Errorf("error = %v, want substring 'update dashboard CM'", err)
	}
}

// Dashboard update path: missing template ConfigMap → error.
func TestDashboard_UpdateMissingTemplate(t *testing.T) {
	ctx := context.Background()
	ob := testOBNamespace("update-no-template")
	existingCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "vaultx-update-no-template-dashboard",
			Namespace: testTargetNS,
		},
	}
	cs := fake.NewSimpleClientset(existingCM)
	m := newTestDashboardManager(cs)

	err := m.Dashboard(ctx, ob)
	if err == nil {
		t.Fatal("Dashboard() should return error when template ConfigMap is absent during update")
	}
}

// cmSuffix: empty CMSuffix defaults to "dashboard"; non-empty returns the value.
func TestCMSuffix(t *testing.T) {
	t.Run("empty CMSuffix returns dashboard", func(t *testing.T) {
		m := &DashboardManager{}
		if got := m.cmSuffix(); got != "dashboard" {
			t.Errorf("cmSuffix() = %q, want %q", got, "dashboard")
		}
	})
	t.Run("non-empty CMSuffix is returned as-is", func(t *testing.T) {
		m := &DashboardManager{CMSuffix: "kms-dashboard"}
		if got := m.cmSuffix(); got != "kms-dashboard" {
			t.Errorf("cmSuffix() = %q, want %q", got, "kms-dashboard")
		}
	})
}

// buildConfigMapName uses CMSuffix when set.
func TestBuildConfigMapName_WithCMSuffix(t *testing.T) {
	m := &DashboardManager{CMSuffix: "kms-dashboard"}
	ob := testOBNamespace("my-ns")
	want := "vaultx-my-ns-kms-dashboard"
	if got := m.buildConfigMapName(ob); got != want {
		t.Errorf("buildConfigMapName() = %q, want %q", got, want)
	}
}

// buildDashboard with CMSuffix="kms-dashboard": CM name and data key both use the suffix.
func TestBuildDashboard_WithCMSuffix(t *testing.T) {
	m := newTestDashboardManagerWithSuffix(fake.NewSimpleClientset(), "kms-dashboard")
	ob := testOBNamespace("team-alpha")
	tpl := testTemplateCM()

	cm, err := m.buildDashboard(tpl, ob)
	if err != nil {
		t.Fatalf("buildDashboard() error = %v", err)
	}
	wantName := "vaultx-team-alpha-kms-dashboard"
	if cm.Name != wantName {
		t.Errorf("Name = %q, want %q", cm.Name, wantName)
	}
	wantKey := "vaultx-team-alpha-kms-dashboard.json"
	if _, ok := cm.Data[wantKey]; !ok {
		t.Errorf("expected data key %q not found in %v", wantKey, cm.Data)
	}
	if _, ok := cm.Data["vaultx-team-alpha-dashboard.json"]; ok {
		t.Error("default dashboard key must not exist when CMSuffix is set")
	}
}

// Dashboard create + read-back using CMSuffix="kms-dashboard".
func TestDashboard_CreateWithCMSuffix(t *testing.T) {
	ctx := context.Background()
	fakeClient := fake.NewSimpleClientset(testTemplateCM())
	m := newTestDashboardManagerWithSuffix(fakeClient, "kms-dashboard")
	ob := testOBNamespace("transit-ns")

	if err := m.Dashboard(ctx, ob); err != nil {
		t.Fatalf("Dashboard() error = %v", err)
	}

	cmName := "vaultx-transit-ns-kms-dashboard"
	cm, err := fakeClient.CoreV1().ConfigMaps(testTargetNS).Get(ctx, cmName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("ConfigMap %q not found: %v", cmName, err)
	}
	wantKey := "vaultx-transit-ns-kms-dashboard.json"
	if _, ok := cm.Data[wantKey]; !ok {
		t.Errorf("created ConfigMap missing expected data key %q", wantKey)
	}
}

// Cleanup with CMSuffix="kms-dashboard" deletes the correct CM.
func TestDashboardCleanup_WithCMSuffix(t *testing.T) {
	ctx := context.Background()
	existingCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "vaultx-transit-ns-kms-dashboard",
			Namespace: testTargetNS,
		},
	}
	fakeClient := fake.NewSimpleClientset(existingCM)
	m := newTestDashboardManagerWithSuffix(fakeClient, "kms-dashboard")
	ob := testOBNamespace("transit-ns")

	if err := m.Cleanup(ctx, ob); err != nil {
		t.Fatalf("Cleanup() error = %v", err)
	}
	_, err := fakeClient.CoreV1().ConfigMaps(testTargetNS).Get(ctx, "vaultx-transit-ns-kms-dashboard", metav1.GetOptions{})
	if err == nil {
		t.Error("ConfigMap should have been deleted after Cleanup()")
	}
}

// NewDashbordManager wires CMSuffix from config.
func TestNewDashboardManager_WithCMSuffix(t *testing.T) {
	cfg := DashboardManager{
		TemplateName:      "my-template",
		TemplateNamespace: "template-ns",
		TargetNamespace:   "target-ns",
		OpenbaoSvc:        "my-svc",
		CMSuffix:          "kms-dashboard",
	}
	fakeClient := fake.NewSimpleClientset()

	m := NewDashbordManager(zerolog.Nop(), fakeClient, fakeClient, cfg)

	if m == nil {
		t.Fatal("NewDashbordManager() returned nil")
	}
	if m.CMSuffix != "kms-dashboard" {
		t.Errorf("CMSuffix = %q, want %q", m.CMSuffix, "kms-dashboard")
	}
	// Verify the suffix is used in name generation.
	ob := testOBNamespace("test-ns")
	want := "vaultx-test-ns-kms-dashboard"
	if got := m.buildConfigMapName(ob); got != want {
		t.Errorf("buildConfigMapName() = %q, want %q", got, want)
	}
}

// Dashboard create path: invalid labels YAML from template.
func TestDashboard_CreateBadLabels(t *testing.T) {
	ctx := context.Background()
	badTpl := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testTemplateName,
			Namespace: testTemplateNS,
		},
		Data: map[string]string{
			"template": `{"title": "test"}`,
			"labels":   "- item1\n- item2\n",
		},
	}
	cs := fake.NewSimpleClientset(badTpl)
	m := newTestDashboardManager(cs)
	ob := testOBNamespace("bad-labels-ns")

	err := m.Dashboard(ctx, ob)
	if err == nil {
		t.Fatal("Dashboard() should return error when template has invalid labels YAML")
	}
	if !strings.Contains(err.Error(), "failed parsing labels") {
		t.Errorf("error = %v, want substring 'failed parsing labels'", err)
	}
}
