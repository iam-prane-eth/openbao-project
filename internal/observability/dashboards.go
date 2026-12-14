package observability

import (
	"context"
	"fmt"
	"strings"

	v1alpha1 "openbao-project/pkg/apis/openbao-project/v1alpha1"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/yaml"
)

type DashboardManager struct {
	logger            zerolog.Logger
	k8sClient         kubernetes.Interface
	templateK8sClient kubernetes.Interface
	TemplateName      string
	TemplateNamespace string
	TargetNamespace   string
	OpenbaoSvc        string
	// CMSuffix controls the ConfigMap name and data key suffix.
	// Defaults to "dashboard" when empty (KV engine).
	// Set to "kms-dashboard" for the transit engine.
	CMSuffix string
}

// DashboardReconciler is implemented by *DashboardManager; the controller depends on this for tests.
type DashboardReconciler interface {
	Dashboard(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) error
	Cleanup(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) error
}

func NewDashbordManager(logger zerolog.Logger, destK8s, templateK8s kubernetes.Interface, dbconfig DashboardManager) *DashboardManager {
	return &DashboardManager{
		logger:            logger,
		k8sClient:         destK8s,
		templateK8sClient: templateK8s,
		TemplateName:      dbconfig.TemplateName,
		TemplateNamespace: dbconfig.TemplateNamespace,
		TargetNamespace:   dbconfig.TargetNamespace,
		OpenbaoSvc:        dbconfig.OpenbaoSvc,
		CMSuffix:          dbconfig.CMSuffix,
	}
}

func (m *DashboardManager) Dashboard(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) error {
	m.logger.Info().Str("name", ob.Name).Msg("Creating dashboard")

	exists, err := m.dashboardExists(ctx, ob)
	if err != nil {
		return fmt.Errorf("check dashboard exists: %w", err)
	}

	if !exists {
		return m.createDashboard(ctx, ob)
	}
	return m.updateDashboard(ctx, ob)
}

func (m *DashboardManager) dashboardExists(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) (bool, error) {
	_, err := m.k8sClient.CoreV1().ConfigMaps(m.TargetNamespace).
		Get(ctx, m.buildConfigMapName(ob), metav1.GetOptions{})

	if k8serrors.IsNotFound(err) {
		return false, nil
	}
	return err == nil, err
}

func (m *DashboardManager) cmSuffix() string {
	if m.CMSuffix != "" {
		return m.CMSuffix
	}
	return "dashboard"
}

func (m *DashboardManager) buildConfigMapName(ob *v1alpha1.OpenBaoNamespace) string {
	return fmt.Sprintf("vaultx-%s-%s", ob.Name, m.cmSuffix())
}

func (m *DashboardManager) getTemplate(ctx context.Context) (*corev1.ConfigMap, error) {
	if m.templateK8sClient == nil {
		return nil, fmt.Errorf("template kubernetes client is not configured")
	}
	return m.templateK8sClient.CoreV1().ConfigMaps(m.TemplateNamespace).
		Get(ctx, m.TemplateName, metav1.GetOptions{})
}

func (m *DashboardManager) createDashboard(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) error {
	tmpl, err := m.getTemplate(ctx)
	if err != nil {
		return fmt.Errorf("failed reading template: %w", err)
	}

	desired, err := m.buildDashboard(tmpl, ob)
	if err != nil {
		return err
	}

	_, err = m.k8sClient.CoreV1().ConfigMaps(desired.Namespace).
		Create(ctx, desired, metav1.CreateOptions{})

	if err != nil {
		return fmt.Errorf("create dashboard CM: %w", err)
	}

	m.logger.Info().Str("cm", desired.Name).Msg("Dashboard created")
	return nil
}

func (m *DashboardManager) buildDashboard(tpl *corev1.ConfigMap, ob *v1alpha1.OpenBaoNamespace) (*corev1.ConfigMap, error) {
	dashboardTemplate := tpl.Data["template"]
	labelsTemplate := tpl.Data["labels"]

	replacer := strings.NewReplacer(
		"$OPENBAO_NAMESPACE", ob.Name,
		"$OPENBAO_SERVICE", m.OpenbaoSvc,
		"$UUID", uuid.New().String(),
	)

	processedDashboard := replacer.Replace(dashboardTemplate)
	processedLabels := replacer.Replace(labelsTemplate)

	labels := map[string]string{}
	if err := yaml.Unmarshal([]byte(processedLabels), &labels); err != nil {
		return nil, fmt.Errorf("failed parsing labels: %w", err)
	}

	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      m.buildConfigMapName(ob),
			Namespace: m.TargetNamespace,
			Labels:    labels,
		},
		Data: map[string]string{
			fmt.Sprintf("vaultx-%s-%s.json", ob.Name, m.cmSuffix()): processedDashboard,
		},
	}, nil
}

func (m *DashboardManager) updateDashboard(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) error {
	actual, err := m.k8sClient.CoreV1().ConfigMaps(m.TargetNamespace).
		Get(ctx, m.buildConfigMapName(ob), metav1.GetOptions{})
	if err != nil {
		return err
	}

	tmpl, err := m.getTemplate(ctx)
	if err != nil {
		return err
	}

	desired, err := m.buildDashboard(tmpl, ob)
	if err != nil {
		return err
	}

	desired.ResourceVersion = actual.ResourceVersion

	_, err = m.k8sClient.CoreV1().ConfigMaps(desired.Namespace).
		Update(ctx, desired, metav1.UpdateOptions{})

	if err != nil {
		return fmt.Errorf("update dashboard CM: %w", err)
	}

	m.logger.Info().Str("cm", desired.Name).Msg("Dashboard updated")
	return nil
}

func (m *DashboardManager) Cleanup(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) error {
	m.logger.Info().Msgf("Cleaning up ConfigMap for namespace %s", ob.Name)

	cmName := m.buildConfigMapName(ob)
	err := m.k8sClient.CoreV1().ConfigMaps(m.TargetNamespace).Delete(ctx, cmName, metav1.DeleteOptions{})
	if err != nil {
		if k8serrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("failed to delete dashboard %s: %w", cmName, err)
	}
	m.logger.Info().Msgf("Succesfully deleted cm %s", cmName)
	return nil
}
