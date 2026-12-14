package observability

import (
	"context"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/pkg/errors"
	"github.com/rs/zerolog"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"openbao-project/internal/openbao"
	v1alpha1 "openbao-project/pkg/apis/openbao-project/v1alpha1"
)

const (
	prometheusRuleAPIVersion = "monitoring.coreos.com/v1"
	prometheusRuleKind       = "PrometheusRule"
	prometheusRuleResource   = "prometheusrules"
)

var prometheusRuleGVR = schema.GroupVersionResource{
	Group:    "monitoring.coreos.com",
	Version:  "v1",
	Resource: prometheusRuleResource,
}

// PrometheusRecordingRules reconciles PrometheusRule CRs for OpenBao billing metrics.
// Implemented by *PrometheusRuleManager; the controller depends on this for tests.
type PrometheusRecordingRules interface {
	Reconcile(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) error
	Cleanup(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) error
}

// PrometheusRuleManager manages Prometheus recording rules for OpenBao billing.
// One PrometheusRule CR per OpenBao namespace (vaultx-{ns}) with four groups:
//   - vaultx.billing.apihits.{ns}.snapshot — 10s KV counter snapshots per path
//   - vaultx.billing.apihits.{ns}.delta — 10s reset-aware KV deltas per path
//   - vaultx.billing.activesecrets.{ns} — vaultx:secretmanager_active_secrets:{ns}:sum1h
//   - vaultx.billing.apihits.{ns} — hourly KV sum_over_time(delta10s) per path plus KMS:
//     vaultx:secretmanager_api_hits:{ns}_{path}:delta1h
//     vaultx:kms_api_hits:{ns}:delta1h
//
// Uses OpenBao as source of truth for actual KV paths (not Prometheus rules), so that
// if a KV path was created successfully but rule creation failed, we still create the rule on next reconcile.
type PrometheusRuleManager struct {
	Logger    zerolog.Logger
	Dync      dynamic.Interface
	ObClient  *openbao.OpenBaoClient
	Namespace string // e.g. tcl-monitoring

	// listKVPathsHook, when set (e.g. in unit tests), replaces listing mounts from OpenBao.
	listKVPathsHook func(ctx context.Context, obNamespace string) (map[string]struct{}, error)
}

// Reconcile creates or updates the consolidated vaultx-{ns} PrometheusRule.
func (m *PrometheusRuleManager) Reconcile(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) error {
	m.Logger.Info().Str("namespace", ob.Name).Msg("Reconciling Prometheus recording rules")

	desiredPaths := desiredKVPaths(ob)
	actualPathsFromOpenBao, err := m.listActualKVPathsFromOpenBao(ctx, ob.Name)
	if err != nil {
		return errors.Wrapf(err, "failed to list KV paths from OpenBao for namespace %s", ob.Name)
	}

	apiHitPaths := intersectKVPaths(desiredPaths, actualPathsFromOpenBao)
	desiredRule := m.buildVaultxRule(ob.Name, apiHitPaths)

	ruleName := m.vaultxRuleName(ob.Name)
	exists, err := m.prometheusRuleExists(ctx, ruleName)
	if err != nil {
		return errors.Wrapf(err, "failed to check if vaultx rule exists for %s", ob.Name)
	}

	if !exists {
		m.Logger.Info().Str("rule", ruleName).Str("namespace", ob.Name).Msg("Creating consolidated vaultx PrometheusRule")
		if err := m.createPrometheusRule(ctx, desiredRule); err != nil {
			return errors.Wrapf(err, "failed to create vaultx rule for %s", ob.Name)
		}
		m.Logger.Info().Str("rule", ruleName).Str("namespace", ob.Name).Msg("Successfully created vaultx PrometheusRule")
	} else {
		current, err := m.Dync.Resource(prometheusRuleGVR).Namespace(m.Namespace).Get(ctx, ruleName, metav1.GetOptions{})
		if err != nil {
			return errors.Wrapf(err, "failed to get vaultx rule %s", ruleName)
		}
		if prometheusRuleSpecEqual(current, desiredRule) {
			m.Logger.Info().Str("rule", ruleName).Str("namespace", ob.Name).Msg("Vaultx PrometheusRule already up to date")
		} else {
			m.Logger.Info().Str("rule", ruleName).Str("namespace", ob.Name).Msg("Updating consolidated vaultx PrometheusRule")
			desiredRule.SetResourceVersion(current.GetResourceVersion())
			if _, err := m.Dync.Resource(prometheusRuleGVR).Namespace(m.Namespace).Update(ctx, desiredRule, metav1.UpdateOptions{}); err != nil {
				return errors.Wrapf(err, "failed to update vaultx rule for %s", ob.Name)
			}
			m.Logger.Info().Str("rule", ruleName).Str("namespace", ob.Name).Msg("Successfully updated vaultx PrometheusRule")
		}
	}

	return nil
}

// Cleanup deletes the consolidated vaultx rule for the namespace.
func (m *PrometheusRuleManager) Cleanup(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) error {
	m.Logger.Info().Str("namespace", ob.Name).Msg("Cleaning up Prometheus recording rules")

	ruleName := m.vaultxRuleName(ob.Name)
	m.Logger.Info().Str("rule", ruleName).Str("namespace", ob.Name).Msg("Deleting vaultx PrometheusRule")
	if err := m.deletePrometheusRule(ctx, ruleName); err != nil {
		return errors.Wrapf(err, "failed to delete vaultx rule %s", ruleName)
	}

	m.Logger.Info().Str("namespace", ob.Name).Msg("Prometheus recording rules cleaned up successfully")
	return nil
}

func (m *PrometheusRuleManager) vaultxRuleName(ns string) string {
	return fmt.Sprintf("vaultx-%s", strings.ToLower(ns))
}

func (m *PrometheusRuleManager) activeSecretsGroupName(ns string) string {
	return fmt.Sprintf("vaultx.billing.activesecrets.%s", strings.ToLower(ns))
}

func (m *PrometheusRuleManager) billingSnapshotGroupName(ns string) string {
	return fmt.Sprintf("vaultx.billing.apihits.%s.snapshot", strings.ToLower(ns))
}

func (m *PrometheusRuleManager) billingDeltaGroupName(ns string) string {
	return fmt.Sprintf("vaultx.billing.apihits.%s.delta", strings.ToLower(ns))
}

func (m *PrometheusRuleManager) apiHitsGroupName(ns string) string {
	return fmt.Sprintf("vaultx.billing.apihits.%s", strings.ToLower(ns))
}

func (m *PrometheusRuleManager) activeSecretsRecordName(ns string) string {
	// :sum1h — gauge rolled up over 1h, then summed across mounts (not increase(); that is for counters).
	return fmt.Sprintf("vaultx:secretmanager_active_secrets:%s:sum1h", ns)
}

func (m *PrometheusRuleManager) billingCurrentRecordName(ns, path string) string {
	return fmt.Sprintf("vaultx:billing_apihits:%s:current", metricSuffix(ns, path))
}

func (m *PrometheusRuleManager) billingDelta10sRecordName(ns, path string) string {
	return fmt.Sprintf("vaultx:billing_apihits:%s:delta10s", metricSuffix(ns, path))
}

func (m *PrometheusRuleManager) apiHitsKVRecordName(ns, path string) string {
	return fmt.Sprintf("vaultx:secretmanager_api_hits:%s:delta1h", metricSuffix(ns, path))
}

func (m *PrometheusRuleManager) apiHitsKMSRecordName(ns string) string {
	return fmt.Sprintf("vaultx:kms_api_hits:%s:delta1h", strings.ToLower(ns))
}

// metricSuffix returns the suffix used in Prometheus metrics (namespace_path with underscores).
func metricSuffix(ns, path string) string {
	return fmt.Sprintf("%s_%s", ns, path)
}

func intersectKVPaths(desired, actual map[string]struct{}) []string {
	var paths []string
	for path := range desired {
		if _, ok := actual[path]; ok {
			paths = append(paths, path)
		}
	}
	sort.Strings(paths)
	return paths
}

func desiredKVPaths(ob *v1alpha1.OpenBaoNamespace) map[string]struct{} {
	paths := make(map[string]struct{})
	for _, m := range ob.Spec.Memberships {
		for _, engine := range m.Engines {
			if strings.ToLower(engine.Type) == "transit" {
				continue
			}
			for _, p := range engine.Paths {
				paths[p.Name] = struct{}{}
			}
		}
	}
	return paths
}

// listActualKVPathsFromOpenBao lists KV engine paths that exist in the given OpenBao namespace.
func (m *PrometheusRuleManager) listActualKVPathsFromOpenBao(ctx context.Context, obNamespace string) (map[string]struct{}, error) {
	if m.listKVPathsHook != nil {
		return m.listKVPathsHook(ctx, obNamespace)
	}
	m.ObClient.Client.SetNamespace(obNamespace)
	defer m.ObClient.Client.SetNamespace("")

	mounts, err := m.ObClient.Client.Sys().ListMountsWithContext(ctx)
	if err != nil {
		return nil, err
	}

	paths := make(map[string]struct{})
	for mountPath, mount := range mounts {
		if mount.Type != "kv" {
			continue
		}
		engineName := strings.TrimSuffix(mountPath, "/")
		switch engineName {
		case "sys", "identity", "cubbyhole":
			continue
		}
		paths[engineName] = struct{}{}
	}
	return paths, nil
}

func (m *PrometheusRuleManager) prometheusRuleExists(ctx context.Context, name string) (bool, error) {
	_, err := m.Dync.Resource(prometheusRuleGVR).Namespace(m.Namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if k8serrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func prometheusRuleLabels() map[string]interface{} {
	return map[string]interface{}{
		"app":      "kube-prometheus-stack",
		"chart":    "kube-prometheus-stack-13.10.0",
		"heritage": "Helm",
		"release":  "prometheus",
	}
}

func kvSnapshotExpr(suffix string) string {
	return fmt.Sprintf(`sum({__name__=~"vault_route_(read|create|update|delete)_%s__count"})`, suffix)
}

func kvDelta10sExpr(currentRecord string) string {
	return fmt.Sprintf(`sum(
  (
    (%s - %s offset 10s) > 0
  )
  or
  (
    %s < %s offset 10s
  )
  or
  (
    %s unless %s offset 10s
  )
)`, currentRecord, currentRecord, currentRecord, currentRecord, currentRecord, currentRecord)
}

func kmsTransitSelector(ns string) string {
	return fmt.Sprintf(`openbao_transit_responses_total{exported_namespace="%s",operation!~"keys|rotate"}`, ns)
}

func kmsAPIHitsExpr(ns string) string {
	sel := kmsTransitSelector(ns)
	return fmt.Sprintf(`sum(
  (
    (
      max_over_time(
        %s[1h]
      )
      -
      min_over_time(
        %s[1h]
      )
    )
    +
    (
      min_over_time(
        %s[1h]
      )
      unless on (exported_namespace, operation, key, key_type, instance, pod)
      min_over_time(
        %s[1h] offset 1h
      )
    )
  )
  or
  (
    max_over_time(
      %s[1h]
    )
    -
    min_over_time(
      %s[1h]
    )
  )
)`, sel, sel, sel, sel, sel, sel)
}

func (m *PrometheusRuleManager) buildVaultxRule(ns string, apiHitPaths []string) *unstructured.Unstructured {
	snapshotRules := make([]interface{}, 0, len(apiHitPaths))
	deltaRules := make([]interface{}, 0, len(apiHitPaths))
	hourlyRules := make([]interface{}, 0, len(apiHitPaths)+1)

	for _, path := range apiHitPaths {
		suffix := metricSuffix(ns, path)
		currentRecord := m.billingCurrentRecordName(ns, path)
		delta10sRecord := m.billingDelta10sRecordName(ns, path)

		snapshotRules = append(snapshotRules, map[string]interface{}{
			"record": currentRecord,
			"expr":   kvSnapshotExpr(suffix),
		})
		deltaRules = append(deltaRules, map[string]interface{}{
			"record": delta10sRecord,
			"expr":   kvDelta10sExpr(currentRecord),
		})
		hourlyRules = append(hourlyRules, map[string]interface{}{
			"record": m.apiHitsKVRecordName(ns, path),
			"expr": fmt.Sprintf(`sum_over_time(
  %s[1h]
)`, delta10sRecord),
		})
	}

	hourlyRules = append(hourlyRules, map[string]interface{}{
		"record": m.apiHitsKMSRecordName(ns),
		"expr":   kmsAPIHitsExpr(ns),
	})

	rule := map[string]interface{}{
		"apiVersion": prometheusRuleAPIVersion,
		"kind":       prometheusRuleKind,
		"metadata": map[string]interface{}{
			"name":      m.vaultxRuleName(ns),
			"namespace": m.Namespace,
			"labels":    prometheusRuleLabels(),
		},
		"spec": map[string]interface{}{
			"groups": buildRuleGroups(ns, snapshotRules, deltaRules, hourlyRules, m),
		},
	}

	return &unstructured.Unstructured{Object: rule}
}

func buildRuleGroups(
	ns string,
	snapshotRules, deltaRules, hourlyRules []interface{},
	m *PrometheusRuleManager,
) []interface{} {
	groups := make([]interface{}, 0, 4)
	if len(snapshotRules) > 0 {
		groups = append(groups, map[string]interface{}{
			"name":     m.billingSnapshotGroupName(ns),
			"interval": "10s",
			"rules":    snapshotRules,
		})
	}
	if len(deltaRules) > 0 {
		groups = append(groups, map[string]interface{}{
			"name":     m.billingDeltaGroupName(ns),
			"interval": "10s",
			"rules":    deltaRules,
		})
	}
	groups = append(groups, map[string]interface{}{
		"name":     m.activeSecretsGroupName(ns),
		"interval": "5m",
		"rules": []interface{}{
			map[string]interface{}{
				"record": m.activeSecretsRecordName(ns),
				"expr": fmt.Sprintf(`sum by (exported_namespace) (
  max by (exported_namespace, mount_point) (
    max_over_time(vault_secret_kv_count{exported_namespace="%s"}[1h])
  )
)`, ns),
			},
		},
	})
	groups = append(groups, map[string]interface{}{
		"name":     m.apiHitsGroupName(ns),
		"interval": "5m",
		"rules":    hourlyRules,
	})
	return groups
}

func (m *PrometheusRuleManager) createPrometheusRule(ctx context.Context, obj *unstructured.Unstructured) error {
	_, err := m.Dync.Resource(prometheusRuleGVR).Namespace(m.Namespace).Create(ctx, obj, metav1.CreateOptions{})
	return err
}

func prometheusRuleSpecEqual(current, desired *unstructured.Unstructured) bool {
	currentSpec, ok, _ := unstructured.NestedMap(current.Object, "spec")
	if !ok {
		return false
	}
	desiredSpec, ok, _ := unstructured.NestedMap(desired.Object, "spec")
	if !ok {
		return false
	}
	return reflect.DeepEqual(currentSpec, desiredSpec)
}

func (m *PrometheusRuleManager) deletePrometheusRule(ctx context.Context, name string) error {
	err := m.Dync.Resource(prometheusRuleGVR).Namespace(m.Namespace).Delete(ctx, name, metav1.DeleteOptions{})
	if err != nil && k8serrors.IsNotFound(err) {
		return nil
	}
	return err
}
