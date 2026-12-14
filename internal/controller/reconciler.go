package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"openbao-project/internal/config"
	"openbao-project/internal/networking"
	openbao "openbao-project/internal/openbao"
	v1alpha1 "openbao-project/pkg/apis/openbao-project/v1alpha1"
	"strings"
	"time"

	"github.com/hashicorp/vault/api"
	"github.com/rs/zerolog"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"openbao-project/internal/metrics"
	obs "openbao-project/internal/observability"
)

const (
	catalystPolicyName = "catalyst-policy"
	catalystTokenPeriod = "720h" // 30 days (under default max_lease_ttl of 768h)
	// Source (minit) keeps the legacy Secret name so existing catalyst consumers keep working.
	catalystTokenSecretPrefixSource = "tcx-vaultx-catalyst-token-"
	// Destination (vaultx-<opns>) uses the CRD/status name for vaultx-api and later catalyst.
	catalystTokenSecretPrefixDest = "vaultx-tcx-token-"
	tcxRotateAttempts             = 3

	// Platform preset policies (VaultX token bind targets). Upserted every reconcile;
	// not deleted by CleanupPolicies (unlike OIDC *-policy membership ACLs).
	vaultxSecretsReadPolicy  = "vaultx-secrets-read"
	vaultxSecretsAdminPolicy = "vaultx-secrets-admin"
	vaultxKeysReadPolicy     = "vaultx-keys-read"
	vaultxKeysAdminPolicy    = "vaultx-keys-admin"
)

var openBaoNamespaceGVR = schema.GroupVersionResource{
	Group:    v1alpha1.GroupVersion.Group,
	Version:  v1alpha1.GroupVersion.Version,
	Resource: "openbaonamespaces",
}

// isNotFound returns true when the Vault/OpenBao SDK error represents a 404 response.
func isNotFound(err error) bool {
	var respErr *api.ResponseError
	if errors.As(err, &respErr) {
		return respErr.StatusCode == 404
	}
	return false
}

// Reconciler defines the interface for reconciling OpenBaoNamespace resources.
type Reconciler interface {
	Reconcile(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) (v1alpha1.OpenBaoNamespaceStatus, error)
	Cleanup(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) error
	RotateAllTcxTokens(ctx context.Context) TcxBulkRotateResult
}

// TcxBulkRotateResult summarizes a PingSource-driven bulk TCX token rotate.
type TcxBulkRotateResult struct {
	Rotated int      `json:"rotated"`
	Failed  int      `json:"failed"`
	Errors  []string `json:"errors,omitempty"`
}

type ReconcilerService struct {
	logger                 zerolog.Logger
	vault                  openbao.OpenBaoVault
	baseURL                string
	ingressVIP             string
	ingressHostSuffix      string               // host suffix for per-tenant Gateway/VS
	destinationClusterName string               // DESTINATION_CLUSTER_NAME — used in per-tenant ingress hostname
	vaultxAPIURL           string               // vaultxApiURL from secret — vaultx-api base + status.customAPIsURL
	openBaoRootToken       string               // root Bearer for vaultx-api when creating catalyst-policy tokens
	sourceClient           kubernetes.Interface // in-cluster: catalyst Secret in OPNS namespace
	sourceDyn              dynamic.Interface    // in-cluster: list OpenBaoNamespace CRs
	destClient             kubernetes.Interface // dest cluster: mirror catalyst Secret in vaultx-<opns>
	db                     obs.DashboardReconciler
	kmsdb                  obs.DashboardReconciler
	grafanaRBAC            obs.GrafanaRBACReconciler
	prometheusRules        obs.PrometheusRecordingRules
	istioRouting           networking.IstioRoutingReconciler
	metrics                metrics.Metrics
}

// defaultVaultOps implements openbao.OpenBaoVault using a real Vault API client.
type defaultVaultOps struct {
	ob      *openbao.OpenBaoClient
	baseURL string
	logger  zerolog.Logger
}

func newDefaultVaultOps(ob *openbao.OpenBaoClient, baseURL string, logger zerolog.Logger) openbao.OpenBaoVault {
	return &defaultVaultOps{ob: ob, baseURL: baseURL, logger: logger}
}

func (v *defaultVaultOps) CreateNamespace(ctx context.Context, name string) error {
	v.logger.Info().
		Str("namespace", name).
		Msg("Creating namespace in OpenBao")
	v.ob.Client.SetNamespace("")
	_, err := v.ob.Client.Logical().Write("sys/namespaces/"+name, map[string]interface{}{})
	return err
}

func (v *defaultVaultOps) DeleteNamespace(ctx context.Context, name string) error {
	v.ob.Client.SetNamespace("")
	endpoint := fmt.Sprintf("sys/namespaces/%s", name)
	_, err := v.ob.Client.Logical().Delete(endpoint)
	if err != nil && isNotFound(err) {
		// Namespace already gone — treat as success so Cleanup is idempotent.
		// Without this, the second finalize call (Metacontroller retries on 500) would
		// get a 404 from OpenBao, propagate it as an error, and loop indefinitely.
		v.logger.Info().Str("namespace", name).Msg("OpenBao namespace already deleted, skipping")
		return nil
	}
	return err
}

func (v *defaultVaultOps) CleanupOIDCRoles(ctx context.Context, namespace string) {
	v.ob.Client.SetNamespace(namespace)

	roles, err := v.ob.Client.Logical().List("auth/oidc/role")
	if err != nil {
		v.logger.Warn().
			Err(err).
			Str("namespace", namespace).
			Msg("Failed to list OIDC roles, skipping cleanup")
		return
	}

	if roles == nil || roles.Data == nil {
		return
	}

	for _, role := range roles.Data["keys"].([]interface{}) {
		rname := role.(string)
		_, err = v.ob.Client.Logical().Delete("auth/oidc/role/" + rname)
		if err != nil {
			v.logger.Warn().Err(err).Str("role", rname).Msg("Failed to delete OIDC role")
			continue
		}
		v.logger.Info().
			Str("namespace", namespace).
			Str("role", rname).
			Msg("Deleted OIDC role")
	}
}

func (v *defaultVaultOps) CleanupPolicies(ctx context.Context, namespace string) {
	v.ob.Client.SetNamespace(namespace)

	policies, err := v.ob.Client.Sys().ListPolicies()
	if err != nil {
		v.logger.Warn().
			Err(err).
			Str("namespace", namespace).
			Msg("Failed to list policies, skipping cleanup")
		return
	}

	for _, p := range policies {
		if isManagedPolicy(p) {
			err = v.ob.Client.Sys().DeletePolicy(p)
			if err != nil {
				v.logger.Warn().Err(err).Str("policy", p).Msg("Failed to delete policy")
				continue
			}
			v.logger.Info().
				Str("namespace", namespace).
				Str("policy", p).
				Msg("Deleted policy")
		}
	}
}

func (v *defaultVaultOps) ListKVMountPaths(ctx context.Context) (map[string]struct{}, error) {
	mounts, err := v.ob.Client.Sys().ListMountsWithContext(ctx)
	if err != nil {
		return nil, err
	}

	actual := make(map[string]struct{})

	for mountPath, mount := range mounts {
		if mount.Type != "kv" {
			continue
		}

		engineName := strings.TrimSuffix(mountPath, "/")

		switch engineName {
		case "sys", "identity", "cubbyhole":
			continue
		}

		actual[engineName] = struct{}{}
	}

	return actual, nil
}

func (v *defaultVaultOps) Unmount(ctx context.Context, engine string) error {
	return v.ob.Client.Sys().UnmountWithContext(ctx, engine)
}

func (v *defaultVaultOps) EnableKVEngine(ctx context.Context, namespace, pathname string) error {
	v.logger.Info().
		Str("namespace", namespace).
		Str("path", pathname).
		Msg("Enabling secret engine")
	v.ob.Client.SetNamespace(namespace)

	err := v.ob.Client.Sys().Mount(pathname, &api.MountInput{
		Type: "kv",
		Options: map[string]string{
			"version": "2",
		},
	})

	if err != nil {
		if strings.Contains(err.Error(), "path is already in use") ||
			strings.Contains(err.Error(), "existing mount at") ||
			strings.Contains(err.Error(), "already enabled") ||
			strings.Contains(err.Error(), "already exists") {
			v.logger.Warn().
				Str("namespace", namespace).
				Str("path", pathname).
				Msg("Secret engine already exists, skipping")
			return nil
		}
		return err
	}

	return nil
}

func (v *defaultVaultOps) EnableTransitEngine(ctx context.Context, namespace string) error {
	v.logger.Info().
		Str("namespace", namespace).
		Msg("Enabling transit engine")
	v.ob.Client.SetNamespace(namespace)

	err := v.ob.Client.Sys().Mount("transit", &api.MountInput{
		Type: "transit",
	})

	if err != nil {
		if strings.Contains(err.Error(), "path is already in use") ||
			strings.Contains(err.Error(), "existing mount at") ||
			strings.Contains(err.Error(), "already enabled") ||
			strings.Contains(err.Error(), "already exists") {
			v.logger.Warn().
				Str("namespace", namespace).
				Msg("Transit engine already enabled, skipping")
			return nil
		}
		return err
	}

	return nil
}

// CreateTransitKey creates a transit key. Callers must confirm the key does not exist (see reconcileTransitKey).
func (v *defaultVaultOps) CreateTransitKey(ctx context.Context, namespace, keyName string, opts openbao.TransitKeyCreateOptions) error {
	v.ob.Client.SetNamespace(namespace)

	v.logger.Info().
		Str("namespace", namespace).
		Str("key", keyName).
		Msg("Creating transit key")

	data := map[string]interface{}{}
	if opts.KeyType != "" {
		data["type"] = opts.KeyType
	}
	if opts.Derived {
		data["derived"] = true
	}
	if opts.ConvergentEncryption {
		data["convergent_encryption"] = true
	}

	_, err := v.ob.Client.Logical().WriteWithContext(
		ctx,
		fmt.Sprintf("transit/keys/%s", keyName),
		data,
	)
	if err != nil {
		return err
	}

	return nil
}

// UpdateTransitKeyConfig applies tunable transit key settings (partial update).
func (v *defaultVaultOps) UpdateTransitKeyConfig(ctx context.Context, namespace, keyName string, opts openbao.TransitKeyConfigOptions) error {
	v.ob.Client.SetNamespace(namespace)

	data := map[string]interface{}{}
	if opts.Exportable != nil {
		data["exportable"] = *opts.Exportable
	}
	if opts.DeletionAllowed != nil {
		data["deletion_allowed"] = *opts.DeletionAllowed
	}
	if opts.AutoRotationPeriod != "" {
		data["auto_rotate_period"] = opts.AutoRotationPeriod
	}
	if opts.MinEncryptionVersion != nil {
		data["min_encryption_version"] = *opts.MinEncryptionVersion
	}
	if opts.MinDecryptionVersion != nil {
		data["min_decryption_version"] = *opts.MinDecryptionVersion
	}
	if len(data) == 0 {
		return nil
	}

	v.logger.Info().
		Str("namespace", namespace).
		Str("key", keyName).
		Msg("Updating transit key config")

	_, err := v.ob.Client.Logical().WriteWithContext(
		ctx,
		fmt.Sprintf("transit/keys/%s/config", keyName),
		data,
	)
	return err
}

// keyconfig what backend openbao currently has
func (v *defaultVaultOps) ReadTransitKey(ctx context.Context, namespace, keyName string) (openbao.TransitKeyState, error) {
	v.ob.Client.SetNamespace(namespace)

	secret, err := v.ob.Client.Logical().ReadWithContext(ctx, fmt.Sprintf("transit/keys/%s", keyName))
	if err != nil {
		return openbao.TransitKeyState{}, err
	}
	if secret == nil || secret.Data == nil {
		return openbao.TransitKeyState{}, nil
	}

	return openbao.TransitKeyState{
		Exists:          true,
		LatestVersion:   parseTransitLatestVersion(secret.Data),
		DeletionAllowed: parseTransitBool(secret.Data["deletion_allowed"]),
	}, nil
}

func parseTransitBool(v interface{}) bool {
	switch b := v.(type) {
	case bool:
		return b
	default:
		return false
	}
}

func parseTransitLatestVersion(data map[string]interface{}) int {
	switch v := data["latest_version"].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case int64:
		return int(v)
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return 0
		}
		return int(n)
	default:
		return 0
	}
}

func (v *defaultVaultOps) DeleteTransitKey(ctx context.Context, namespace, keyName string) error {
	v.logger.Info().
		Str("namespace", namespace).
		Str("key", keyName).
		Msg("Deleting transit key")
	v.ob.Client.SetNamespace(namespace)

	// Caller must ensure deletion_allowed is already true on the key (from CR keyConfig).
	// Do not force-enable it here — keys with deletion_allowed=false must not be hard-deleted.
	_, err := v.ob.Client.Logical().DeleteWithContext(ctx, fmt.Sprintf("transit/keys/%s", keyName))
	return err
}

// read keyvalues in trasnit-metadata/tcx-provisioned secret
func (v *defaultVaultOps) readTransitMetadataFields(ctx context.Context) (map[string]interface{}, error) {
	secret, err := v.ob.Client.Logical().ReadWithContext(
		ctx,
		fmt.Sprintf("%s/data/%s", openbao.TransitMetadataKVMount, openbao.TransitProvisionedSecret),
	)
	if err != nil {
		return nil, err
	}
	if secret == nil || secret.Data == nil {
		return map[string]interface{}{}, nil
	}
	raw, ok := secret.Data["data"].(map[string]interface{})
	if !ok || raw == nil {
		return map[string]interface{}{}, nil
	}
	return raw, nil
}

func (v *defaultVaultOps) writeTransitMetadataFields(ctx context.Context, fields map[string]interface{}) error {
	_, err := v.ob.Client.Logical().WriteWithContext(
		ctx,
		fmt.Sprintf("%s/data/%s", openbao.TransitMetadataKVMount, openbao.TransitProvisionedSecret),
		map[string]interface{}{"data": fields},
	)
	return err
}

func (v *defaultVaultOps) GetProvisionedTransitKeyNames(ctx context.Context, namespace string) (map[string]struct{}, error) {
	v.ob.Client.SetNamespace(namespace)

	fields, err := v.readTransitMetadataFields(ctx)
	if err != nil {
		return nil, err
	}
	return parseProvisionedTransitKeyNames(fields), nil
}

func (v *defaultVaultOps) SetTransitKeyCreatedTimeLedger(ctx context.Context, namespace, keyName string) error {
	v.ob.Client.SetNamespace(namespace)

	fields, err := v.readTransitMetadataFields(ctx)
	if err != nil {
		return err
	}

	fields[openbao.TransitKeyCreatedTimeLedgerField(keyName)] = time.Now().UTC().Format("2006-01-02T15:04:05")
	return v.writeTransitMetadataFields(ctx, fields)
}

func (v *defaultVaultOps) RemoveProvisionedTransitKey(ctx context.Context, namespace, keyName string) error {
	v.ob.Client.SetNamespace(namespace)

	fields, err := v.readTransitMetadataFields(ctx)
	if err != nil {
		return err
	}

	delete(fields, openbao.TransitKeyCreatedTimeLedgerField(keyName))
	return v.writeTransitMetadataFields(ctx, fields)
}

func (v *defaultVaultOps) PutPolicy(ctx context.Context, namespace, policyName, policy string) error {
	v.logger.Info().
		Str("namespace", namespace).
		Str("policy", policyName).
		Msg("Creating policy")
	v.ob.Client.SetNamespace(namespace)
	return v.ob.Client.Sys().PutPolicy(policyName, policy)
}

func (v *defaultVaultOps) CreateOrphanPeriodicToken(ctx context.Context, namespace string, policies []string, period, displayName string) (string, error) {
	v.logger.Info().
		Str("namespace", namespace).
		Str("displayName", displayName).
		Str("period", period).
		Strs("policies", policies).
		Msg("Creating orphan periodic token")
	v.ob.Client.SetNamespace(namespace)

	secret, err := v.ob.Client.Auth().Token().CreateOrphan(&api.TokenCreateRequest{
		Policies:    policies,
		Period:      period,
		DisplayName: displayName,
		Renewable:   boolPtr(true),
	})
	if err != nil {
		return "", err
	}
	if secret == nil || secret.Auth == nil || secret.Auth.ClientToken == "" {
		return "", fmt.Errorf("token create returned empty client_token")
	}
	return secret.Auth.ClientToken, nil
}

func (v *defaultVaultOps) RevokeOrphanToken(ctx context.Context, namespace, token string) error {
	if strings.TrimSpace(token) == "" {
		return nil
	}
	v.logger.Info().
		Str("namespace", namespace).
		Msg("Revoking orphan token")
	v.ob.Client.SetNamespace(namespace)
	return v.ob.Client.Auth().Token().RevokeOrphan(token)
}

func boolPtr(b bool) *bool { return &b }

func (v *defaultVaultOps) EnableOIDC(ctx context.Context, namespace string) error {
	v.logger.Info().
		Str("namespace", namespace).
		Msg("Enabling OIDC")
	v.ob.Client.SetNamespace(namespace)

	err := v.ob.Client.Sys().EnableAuthWithOptions(
		"oidc",
		&api.EnableAuthOptions{Type: "oidc"},
	)

	if err != nil {
		if strings.Contains(err.Error(), "path is already in use") {
			v.logger.Warn().
				Str("namespace", namespace).
				Msg("OIDC already enabled, skipping")
			return nil
		}
		return err
	}

	return nil
}

func (v *defaultVaultOps) ConfigureOIDC(ctx context.Context, namespace, user string) error {
	v.logger.Info().
		Str("namespace", namespace).
		Msg("Configuring OIDC")
	v.ob.Client.SetNamespace(namespace)

	roleName := openbaoSafeUser(user)

	data := map[string]interface{}{
		"oidc_discovery_url": "https://ipcloud.example.com/iks-auth/realms/idp",
		"oidc_client_id":     "iks",
		"oidc_client_secret": "NmV2Vv3DSOMGS9JBlp3HFRbRStao07jc",
		"default_role":       roleName,
		"tls_skip_verify":    true,
	}

	_, err := v.ob.Client.Logical().Write("auth/oidc/config", data)
	return err
}

func (v *defaultVaultOps) CreateOIDCRole(ctx context.Context, namespace, user string, baseURL string) error {
	v.logger.Info().
		Str("user", user).
		Msg("Creating OIDC role")
	v.ob.Client.SetNamespace(namespace)

	safe := openbaoSafeUser(user)
	policyName := safe + "-policy"

	data := map[string]interface{}{
		"policies":   []string{policyName},
		"user_claim": "email",
		"bound_claims": map[string]interface{}{
			"email": []string{user},
		},
		"allowed_redirect_uris": []string{
			fmt.Sprintf("%s/ui/vault/auth/oidc/oidc/callback", baseURL),
			fmt.Sprintf("%s/oidc/callback", baseURL),
			fmt.Sprintf("%s/oidc/oidc/callback", baseURL),
		},
		"bound_audiences":   "iks",
		"oidc_scopes":       []string{"openid", "email"},
		"role_type":         "oidc",
		"default_lease_ttl": "700h",
		"max_lease_ttl":     "8760h",
	}

	_, err := v.ob.Client.Logical().Write(
		fmt.Sprintf("auth/oidc/role/%s", safe),
		data,
	)

	return err
}

func NewReconciler(cfg *config.Settings, logger zerolog.Logger, m ...metrics.Metrics) (Reconciler, error) {
	reconcileMetrics := metrics.Noop()
	if len(m) > 0 && m[0] != nil {
		reconcileMetrics = m[0]
	}

	// --- OpenBao Client ---
	obClient, err := openbao.NewOpenBaoClient(cfg.OpenBaoURL, cfg.OpenBaoToken)
	if err != nil {
		return nil, fmt.Errorf("failed to init OpenBao client: %v", err)
	}

	var sourceClient kubernetes.Interface
	var sourceDynClient dynamic.Interface
	sourceCfg, err := rest.InClusterConfig()
	if err != nil {
		logger.Warn().Msg("Not running inside cluster, no K8s client initialized")
	} else {
		sourceClient, err = kubernetes.NewForConfig(sourceCfg)
		if err != nil {
			return nil, fmt.Errorf("failed to create k8s client: %v", err)
		}
		sourceDynClient, err = dynamic.NewForConfig(sourceCfg)
		if err != nil {
			return nil, fmt.Errorf("error creating source dynamic client: %v", err)
		}
	}

	destConfig, err := config.FetchKubeconfig(cfg)
	if err != nil {
		return nil, err
	}

	var destClient kubernetes.Interface

	destClient, err = kubernetes.NewForConfig(destConfig)
	if err != nil {
		return nil, fmt.Errorf("error creating destination kubernetes client: %v", err)
	}
	destDynClient, err := dynamic.NewForConfig(destConfig)
	if err != nil {
		return nil, fmt.Errorf("error creating destination dynamic kubernetes client: %v", err)
	}

	// Build reconciler service
	r := &ReconcilerService{
		logger:           logger,
		vault:            newDefaultVaultOps(obClient, cfg.OpenBaoURL, logger),
		baseURL:          cfg.OpenBaoURL,
		ingressVIP:       cfg.IngressVIP,
		vaultxAPIURL:     strings.TrimRight(strings.TrimSpace(cfg.VaultxAPIURL), "/"),
		openBaoRootToken: cfg.OpenBaoToken,
		sourceClient:     sourceClient,
		sourceDyn:        sourceDynClient,
		destClient:       destClient,
		metrics:          reconcileMetrics,
	}

	// KV dashboard service
	dbCfg := obs.DashboardManager{
		TemplateName:      "openbao-project-dashboard-template",
		TemplateNamespace: "metacontroller",
		TargetNamespace:   "tcl-monitoring",
		OpenbaoSvc:        cfg.OpenBaoService,
		CMSuffix:          "secret-manager-dashboard",
	}
	r.db = obs.NewDashbordManager(logger, destClient, sourceClient, dbCfg)

	// Transit (KMS) dashboard service — one per-namespace dashboard from openbao-kms-dashboard-template
	kmsDashCfg := obs.DashboardManager{
		TemplateName:      "openbao-kms-dashboard-template",
		TemplateNamespace: "metacontroller",
		TargetNamespace:   "tcl-monitoring",
		OpenbaoSvc:        cfg.OpenBaoService,
		CMSuffix:          "kms-dashboard",
	}
	r.kmsdb = obs.NewDashbordManager(logger, destClient, sourceClient, kmsDashCfg)

	r.grafanaRBAC = &obs.GrafanaRBACManager{
		Logger:    logger,
		Dync:      destDynClient,
		Namespace: "tcl-monitoring",
	}

	r.prometheusRules = &obs.PrometheusRuleManager{
		Logger:    logger,
		Dync:      destDynClient,
		ObClient:  obClient,
		Namespace: "tcl-monitoring",
	}

	// Always wired; per-tenant reconcile runs when spec.externalIP is set.
	r.istioRouting = &networking.IstioRouteManager{
		Logger: logger,
		Dync:   destDynClient,
	}
	if strings.TrimSpace(cfg.IstioVersion) == "" {
		return nil, fmt.Errorf("ISTIO_VERSION is required")
	}
	if strings.TrimSpace(cfg.OpenBaoServiceNamespace) == "" {
		return nil, fmt.Errorf("OPENBAO_SERVICE_NAMESPACE is required")
	}
	r.destinationClusterName = strings.TrimSpace(cfg.DestinationClusterName)
	r.ingressHostSuffix = "cloudservices.example.com"
	mgr := r.istioRouting.(*networking.IstioRouteManager)
	mgr.TLSCredentialName = "star-cloudservices-cert"
	mgr.HostSuffix = r.ingressHostSuffix
	mgr.SelectorLabelKey = "istio-ingressgateway"
	mgr.SelectorLabelPrefix = "vaultx"
	mgr.ClusterName = r.destinationClusterName
	mgr.OpenBaoServiceName = strings.TrimSpace(cfg.OpenBaoService)
	mgr.OpenBaoServiceNamespace = strings.TrimSpace(cfg.OpenBaoServiceNamespace)
	mgr.OpenBaoServicePort = 8200
	mgr.IstioPaaSVersion = strings.TrimSpace(cfg.IstioVersion)

	// Ensure mandatory fields exist
	if cfg.OpenBaoURL == "" {
		return nil, fmt.Errorf("OpenBao URL is not configured")
	}
	if cfg.OpenBaoToken == "" {
		return nil, fmt.Errorf("OpenBao Token is not configured")
	}
	if cfg.OpenBaoService == "" {
		return nil, fmt.Errorf("OpenBao svc is not configured")
	}

	logger.Info().
		Str("openbao", cfg.OpenBaoURL).
		Msg("OpenBao Reconciler initialized")

	return r, nil
}

func (r *ReconcilerService) Reconcile(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) (v1alpha1.OpenBaoNamespaceStatus, error) {
	r.logger.Info().Str("name", ns.Name).Msg("Starting reconciliation")

	//SKIP multiple reconcillations
	if ns.Status.ObservedGeneration == ns.Generation &&
		ns.Status.Status == "Success" {

		r.logger.Info().
			Str("namespace", ns.Name).
			Int64("generation", ns.Generation).
			Msg("Skipping reconciliation: already reconciled successfully")

		return ns.Status, nil
	}

	status := v1alpha1.OpenBaoNamespaceStatus{
		Status:                     "InProgress",
		URL:                        r.initialStatusURL(ns),
		CustomAPIsURL:              r.vaultxAPIURL,
		TenantNamespace:            networking.DestinationK8sNamespace(ns.Name),
		CatalystTokenSecretName:    catalystTokenSecretNameDest(ns.Name),
		TokenMetadataConfigMapName: tokenMetadataConfigMapName(ns.Name),
		IngressVIP:                 networking.ResolveStatusIngressVIP(r.ingressVIP, ns),
		LastApplyTime:              &metav1.Time{Time: time.Now()},
		Memberships:                []v1alpha1.MembershipStatus{},
	}

	defer func() {
		if status.Status == "Failed" {
			r.recordReconcileError(ctx, ns.Name)
		}
	}()

	// -------------------------------
	// Step 1 — Create namespace in OpenBao
	// -------------------------------
	if err := r.vault.CreateNamespace(ctx, ns.Name); err != nil {
		r.logger.Error().Err(err).Msg("Failed to create namespace")
		status.Status = "Failed"
		status.Reason = fmt.Sprintf("failed to create OpenBao namespace: %v", err)
		return status, err
	}

	r.logger.Info().Str("namespace", ns.Name).Msg("Namespace created successfully")

	// Transit + transit-metadata are always mounted so catalyst/VaultX can manage
	// keys without declaring type: transit (or any keys) in the CR.
	if err := r.ensureDefaultTransitMounts(ctx, ns.Name); err != nil {
		r.logger.Error().Err(err).Str("namespace", ns.Name).Msg("failed to enable default transit mounts")
		status.Status = "Failed"
		status.Reason = fmt.Sprintf("failed to enable default transit mounts: %v", err)
		return status, err
	}

	// STEP A - Delete all users and policies in the namespace
	r.vault.CleanupOIDCRoles(ctx, ns.Name)
	r.vault.CleanupPolicies(ctx, ns.Name)

	// STEP B - Cleanup orphan KV secret engines
	r.cleanupKVEngines(ctx, ns)

	// STEP C - reconcile spec

	// -------------------------------
	// Step 2–6 — Process each membership (user)
	// -------------------------------
	for _, member := range ns.Spec.Memberships {
		mStatus := r.processMembership(ctx, ns, ns.Name, member)
		status.Memberships = append(status.Memberships, mStatus)
	}

	// Transit orphan cleanup runs here (after processMembership), not in Step B:
	// On the first transit reconcile the mount is not in actual yet, so Step B does not delete it — nothing to remove.
	// cleanupOrphanTransitKeys must not run before processMembership:
	// - transit-metadata and secret tcx-provisioned are created/updated in processMembership
	// - on first transit reconcile the ledger does not exist yet, so there is nothing to compare
	// - keys removed from the CR are deleted only after this pass has ensured current keys
	//   ledger field <key>CreatedTime is set when the controller creates a new key
	if err := r.cleanupOrphanTransitKeys(ctx, ns); err != nil {
		r.logger.Error().Err(err).Str("namespace", ns.Name).Msg("failed to clean up orphan transit keys")
		status.Status = "Failed"
		status.Reason = fmt.Sprintf("transit key cleanup failed: %v", err)
		return status, err
	}

	// Platform preset policies for VaultX token APIs (upsert; do not delete/recreate).
	if err := r.reconcileVaultxPresetPolicies(ctx, ns); err != nil {
		r.logger.Error().Err(err).Str("namespace", ns.Name).Msg("vaultx preset policies reconcile failed")
		status.Status = "Failed"
		status.Reason = fmt.Sprintf("vaultx preset policies reconcile failed: %v", err)
		return status, err
	}

	// Catalyst operator token: policy + orphan periodic token + Secret in the OPNS namespace.
	if err := r.reconcileCatalystAccess(ctx, ns); err != nil {
		r.logger.Error().Err(err).Str("namespace", ns.Name).Msg("catalyst access reconcile failed")
		status.Status = "Failed"
		status.Reason = fmt.Sprintf("catalyst access reconcile failed: %v", err)
		return status, err
	}

	// Step D - dashboards: always create KV + KMS for every onboarded namespace
	// (empty panels when no engines/memberships yet).
	if err := r.db.Dashboard(ctx, ns); err != nil {
		r.logger.Error().Err(err).Msg("KV dashboard reconciliation failed")
		status.Status = "Failed"
		return status, err
	}
	if err := r.kmsdb.Dashboard(ctx, ns); err != nil {
		r.logger.Error().Err(err).Msg("KMS dashboard reconciliation failed")
		status.Status = "Failed"
		return status, err
	}

	// Step E1 - Grafana RBAC cleanup (memberships deletions-if any)
	rbac, err := r.grafanaRBAC.GetGrafanaRBAC(ctx, ns)
	if err != nil {
		r.logger.Error().
			Err(err).
			Str("openbao", ns.Name).
			Msg("failed to fetch Grafana RBAC for cleanup")
		status.Status = "Failed"
		status.Reason = fmt.Sprintf("failed to fetch Grafana RBAC: %v", err)
		return status, err
	}

	if rbac != nil {
		if len(ns.Spec.Memberships) == 0 {
			r.logger.Info().Msg("All memberships deleted, deleting role and rolebindings for grafanaRBAC")
			// CASE: all memberships deleted → delete role + bindings
			err = r.grafanaRBAC.DeleteRoleAndBinding(
				ctx,
				rbac,
				r.grafanaRBAC.GetOpenBaoRoleName(ns.Name),
			)
		} else {
			// CASE: partial deletion → remove stale bindings
			err = r.grafanaRBAC.CleanupBindingsNotInSpec(
				ctx,
				rbac,
				ns,
			)
		}

		if err != nil {
			r.logger.Error().
				Err(err).
				Str("openbao", ns.Name).
				Msg("failed during Grafana RBAC cleanup")
			status.Status = "Failed"
			status.Reason = fmt.Sprintf("Grafana RBAC cleanup failed: %v", err)
			return status, err
		}
	}

	// Step E2 - GrafanaRBAC- add roles for new memberships
	if err := r.grafanaRBAC.Reconcile(ctx, ns); err != nil {
		r.logger.Error().
			Err(err).
			Str("openbao", ns.Name).
			Msg("failed to reconcile Grafana RBAC")
		status.Status = "Failed"
		status.Reason = fmt.Sprintf("Grafana RBAC reconciliation failed: %v", err)
		return status, err
	}

	// Step F - Prometheus recording rules for billing (api-hits, active-secrets)
	if err := r.prometheusRules.Reconcile(ctx, ns); err != nil {
		r.logger.Error().
			Err(err).
			Str("openbao", ns.Name).
			Msg("failed to reconcile Prometheus recording rules")
		status.Status = "Failed"
		status.Reason = fmt.Sprintf("Prometheus recording rules reconciliation failed: %v", err)
		return status, err
	}

	// Step G - Per-tenant Istio routing when spec.externalIP is set
	if r.istioRouting != nil {
		if networking.UsesCentralIngressForCR(ns) {
			status.URL, status.IngressVIP = r.centralIngressStatus(ns)
			r.logger.Info().
				Str("openbao_namespace", ns.Name).
				Str("url", status.URL).
				Msg("spec.externalIP empty; skipping per-tenant Istio reconcile, cleaning up resources if present")
			if err := r.cleanupStaleIstioRouting(ctx, ns); err != nil {
				r.logger.Error().Err(err).Str("openbao", ns.Name).Msg("failed to clean up per-tenant Istio routing")
				status.Status = "Failed"
				status.Reason = fmt.Sprintf("Istio routing cleanup failed: %v", err)
				return status, err
			}
		} else {
			istioResult, istioErr := r.istioRouting.Reconcile(ctx, ns)
			status.URL = networking.ResolveStatusURL(
				r.baseURL, r.ingressHostSuffix, r.destinationClusterName, ns, istioResult, istioErr,
			)
			status.IngressVIP = networking.ResolveStatusIngressVIP(r.ingressVIP, ns)
			if istioErr != nil {
				r.logger.Error().
					Err(istioErr).
					Str("openbao", ns.Name).
					Bool("gateway_ready", istioResult.GatewayReady).
					Bool("virtual_service_ready", istioResult.VirtualServiceReady).
					Bool("istio_paas_ready", istioResult.IstioPaaSReady).
					Bool("ip_address_pool_ready", istioResult.IPAddressPoolReady).
					Str("status_url", status.URL).
					Msg("failed to reconcile Istio routing resources")
				status.Status = "Failed"
				status.Reason = buildIstioRoutingReason(istioResult, istioErr)
				return status, istioErr
			}
			r.logger.Info().
				Str("openbao_namespace", ns.Name).
				Str("url", status.URL).
				Msg("Istio routing reconciled; status URL resolved")
		}
	}

	// -------------------------------
	// Determine final phase
	// -------------------------------
	anyFailed := false
	for _, m := range status.Memberships {
		if m.Status == "Failed" {
			anyFailed = true
			break
		}
	}

	if anyFailed {
		status.Status = "Failed"
	} else {
		status.Status = "Success"
		r.logger.Info().Str("namespace", ns.Name).Msg("Reconciliation completed successfully")
	}
	status.ObservedGeneration = ns.Generation
	return status, nil
}

func (r *ReconcilerService) recordReconcileError(ctx context.Context, namespace string) {
	if r.metrics == nil {
		return
	}
	r.metrics.RecordReconcileError(ctx, namespace)
}

func (r *ReconcilerService) recordMembershipReconcileError(ctx context.Context, namespace, membership string) {
	if r.metrics == nil {
		return
	}
	r.metrics.RecordMembershipReconcileError(ctx, namespace, membership)
}

// initialStatusURL is set at reconcile start before Step G. CASE 1 uses central openbaoURL;
// CASE 2/3 leaves url empty until Istio routing completes and ResolveStatusURL runs with a real result.
func (r *ReconcilerService) centralIngressStatus(ns *v1alpha1.OpenBaoNamespace) (url, ingressVIP string) {
	return networking.ResolveStatusURL(
			r.baseURL, r.ingressHostSuffix, r.destinationClusterName, ns, networking.IstioRoutingResult{}, nil,
		),
		networking.ResolveStatusIngressVIP(r.ingressVIP, ns)
}

func (r *ReconcilerService) cleanupStaleIstioRouting(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) error {
	if r.istioRouting == nil {
		return nil
	}
	return r.istioRouting.Cleanup(ctx, ns)
}

func (r *ReconcilerService) initialStatusURL(ns *v1alpha1.OpenBaoNamespace) string {
	if networking.UsesCentralIngressForCR(ns) {
		return networking.ResolveStatusURL(
			r.baseURL, r.ingressHostSuffix, r.destinationClusterName, ns, networking.IstioRoutingResult{}, nil,
		)
	}
	return ""
}

// openBaoBaseURL is the OIDC redirect origin: per-tenant host when spec.externalIP is set, else OPENBAO_URL.
func (r *ReconcilerService) openBaoBaseURL(ns *v1alpha1.OpenBaoNamespace) string {
	if !networking.UsesCentralIngressForCR(ns) {
		return networking.OpenBaoUIBaseURL(ns, r.destinationClusterName, r.ingressHostSuffix)
	}
	return strings.TrimRight(r.baseURL, "/")
}

func desiredKVEngines(ns *v1alpha1.OpenBaoNamespace) map[string]struct{} {
	desired := make(map[string]struct{})

	for _, m := range ns.Spec.Memberships {
		for _, engine := range m.Engines {
			if strings.ToLower(engine.Type) == "transit" {
				continue
			}
			for _, p := range engine.Paths {
				desired[p.Name] = struct{}{}
			}
		}
	}

	if namespaceHasTransitEngine(ns) {
		desired[openbao.TransitMetadataKVMount] = struct{}{}
	}

	return desired
}

// namespaceHasTransitEngine is always true: every OPNS gets transit + transit-metadata
// by default (see ensureDefaultTransitMounts). Declaring type: transit in the CR is
// only needed for membership transit ACL and optional CR-managed key onboarding.
func namespaceHasTransitEngine(_ *v1alpha1.OpenBaoNamespace) bool {
	return true
}

// ensureDefaultTransitMounts enables transit-metadata KV + transit secrets engine.
// Idempotent if already mounted. Safe to call even when a membership also enables transit.
func (r *ReconcilerService) ensureDefaultTransitMounts(ctx context.Context, namespace string) error {
	if err := r.vault.EnableKVEngine(ctx, namespace, openbao.TransitMetadataKVMount); err != nil {
		return fmt.Errorf("enabling transit-metadata KV engine: %w", err)
	}
	if err := r.vault.EnableTransitEngine(ctx, namespace); err != nil {
		return fmt.Errorf("enabling transit engine: %w", err)
	}
	r.logger.Info().Str("namespace", namespace).Msg("default transit mounts ensured")
	return nil
}

func desiredTransitKeys(ns *v1alpha1.OpenBaoNamespace) map[string]struct{} {
	desired := make(map[string]struct{})
	for _, m := range ns.Spec.Memberships {
		for _, engine := range m.Engines {
			if strings.ToLower(engine.Type) != "transit" {
				continue
			}
			for _, key := range engine.Keys {
				if key.Name == "" {
					continue
				}
				desired[key.Name] = struct{}{}
			}
		}
	}
	return desired
}

// parseProvisionedTransitKeyNames reads tcx-provisioned and returns controller-provisioned key names.
// Each <keyName>CreatedTime field marks a key the controller created (used for orphan cleanup).
func parseProvisionedTransitKeyNames(fields map[string]interface{}) map[string]struct{} {
	names := make(map[string]struct{})
	for field := range fields {
		if !strings.HasSuffix(field, openbao.TransitKeyCreatedTimeSuffix) {
			continue
		}
		keyName := strings.TrimSuffix(field, openbao.TransitKeyCreatedTimeSuffix)
		if keyName == "" {
			continue
		}
		names[keyName] = struct{}{}
	}
	return names
}

func transitKeysToDelete(provisioned map[string]struct{}, desired map[string]struct{}) []string {
	var toDelete []string
	for keyName := range provisioned {
		if _, keep := desired[keyName]; !keep {
			toDelete = append(toDelete, keyName)
		}
	}
	return toDelete
}

func (r *ReconcilerService) cleanupOrphanTransitKeys(
	ctx context.Context,
	ns *v1alpha1.OpenBaoNamespace,
) error {
	provisioned, err := r.vault.GetProvisionedTransitKeyNames(ctx, ns.Name)
	if err != nil {
		return err
	}
	if len(provisioned) == 0 {
		r.logger.Info().
			Str("namespace", ns.Name).
			Msg("No provisioned transit keys in ledger; skipping orphan cleanup")
		return nil
	}

	desired := desiredTransitKeys(ns)
	toDelete := transitKeysToDelete(provisioned, desired)
	if len(toDelete) == 0 {
		r.logger.Info().
			Str("namespace", ns.Name).
			Msg("No orphan provisioned transit keys to delete")
		return nil
	}

	for _, keyName := range toDelete {
		state, err := r.vault.ReadTransitKey(ctx, ns.Name, keyName)
		if err != nil {
			return fmt.Errorf("reading transit key %q before orphan cleanup: %w", keyName, err)
		}
		if !state.Exists {
			r.logger.Info().
				Str("namespace", ns.Name).
				Str("key", keyName).
				Msg("Orphan transit key already absent in OpenBao; removing ledger entry only")
			if err := r.vault.RemoveProvisionedTransitKey(ctx, ns.Name, keyName); err != nil {
				return fmt.Errorf("removing transit metadata for key %q: %w", keyName, err)
			}
			continue
		}
		if !state.DeletionAllowed {
			// Log only — do not fail reconcile / status. Re-onboard with deletionAllowed: true to allow delete.
			r.logger.Error().
				Str("namespace", ns.Name).
				Str("key", keyName).
				Msg("cannot delete orphan transit key: deletion_allowed is false; onboard the key in the CR with deletionAllowed: true to allow controller deletion")
			continue
		}

		r.logger.Info().
			Str("namespace", ns.Name).
			Str("key", keyName).
			Msg("Deleting orphan provisioned transit key")

		if err := r.vault.DeleteTransitKey(ctx, ns.Name, keyName); err != nil {
			return fmt.Errorf("deleting transit key %q: %w", keyName, err)
		}
		if err := r.vault.RemoveProvisionedTransitKey(ctx, ns.Name, keyName); err != nil {
			return fmt.Errorf("removing transit metadata for key %q: %w", keyName, err)
		}
	}

	return nil
}

func kvEnginesToDelete(
	actual, desired map[string]struct{},
) []string {

	var toDelete []string

	for engine := range actual {
		if _, ok := desired[engine]; !ok {
			toDelete = append(toDelete, engine)
		}
	}

	return toDelete
}

func (r *ReconcilerService) cleanupKVEngines(
	ctx context.Context,
	ns *v1alpha1.OpenBaoNamespace,
) error {

	desired := desiredKVEngines(ns)

	actual, err := r.vault.ListKVMountPaths(ctx)
	if err != nil {
		return err
	}

	toDelete := kvEnginesToDelete(actual, desired)

	for _, engine := range toDelete {
		r.logger.Info().
			Str("engine", engine).
			Msg("Deleting KV secret engine")

		if err := r.vault.Unmount(ctx, engine); err != nil {
			return err
		}
		r.logger.Info().Str("engine", engine).Msg("Sucessfully deleted kv secret engine")
	}

	return nil
}

func isManagedPolicy(policy string) bool {

	switch policy {
	case "default", "root", catalystPolicyName,
		vaultxSecretsReadPolicy, vaultxSecretsAdminPolicy,
		vaultxKeysReadPolicy, vaultxKeysAdminPolicy:
		return false
	}

	// Only delete OIDC membership policies (*-policy) created by this controller.
	return strings.HasSuffix(policy, "-policy")
}

func (r *ReconcilerService) processMembership(
	ctx context.Context,
	ns *v1alpha1.OpenBaoNamespace,
	namespace string,
	m v1alpha1.Membership,
) v1alpha1.MembershipStatus {

	r.logger.Info().Str("user", m.Name).Msg("Processing membership")
	roleName := r.getSafeUser(m.Name)

	m.Name = strings.ToLower(m.Name)
	mStatus := v1alpha1.MembershipStatus{
		Name:         m.Name,
		Status:       "Success",
		Reason:       "",
		OIDCRoleName: roleName,
	}
	defer func() {
		if mStatus.Status == "Failed" {
			r.recordMembershipReconcileError(ctx, namespace, m.Name)
		}
	}()

	finalPolicy := ""
	var kvFailures []string
	var transitFailures []string

	for _, engine := range m.Engines {
		switch strings.ToLower(engine.Type) {
		case "kv":
			for _, path := range engine.Paths {
				verbs := path.Verbs
				if len(verbs) == 0 {
					verbs = []string{"create", "read", "update", "delete", "list"}
				}

				if err := r.vault.EnableKVEngine(ctx, namespace, path.Name); err != nil {
					r.logger.Error().Str("namespace", namespace).Str("user", m.Name).
						Str("path", path.Name).Err(err).Msg("Failed enabling KV engine")
					kvFailures = append(kvFailures,
						fmt.Sprintf("enabling KV engine for path %q: %v", path.Name, err))
					continue
				}
				r.logger.Info().Str("path", path.Name).Msg("Enabled KV engine successfully")
				finalPolicy += generatePolicyRule(path.Name, verbs)
			}

		case "transit":
			if err := r.vault.EnableKVEngine(ctx, namespace, openbao.TransitMetadataKVMount); err != nil {
				r.logger.Error().Str("namespace", namespace).Str("user", m.Name).
					Err(err).Msg("Failed enabling transit-metadata KV engine")
				transitFailures = append(transitFailures,
					fmt.Sprintf("enabling transit-metadata KV engine: %v", err))
				continue
			}

			if err := r.vault.EnableTransitEngine(ctx, namespace); err != nil {
				r.logger.Error().Str("namespace", namespace).Str("user", m.Name).
					Err(err).Msg("Failed enabling transit engine")
				transitFailures = append(transitFailures,
					fmt.Sprintf("enabling transit engine: %v", err))
				continue
			}
			r.logger.Info().Str("namespace", namespace).Msg("Enabled transit engine successfully")

			// Same transit ACL as catalyst-policy: full key CRUD (incl. hard-delete +
			// config), crypto ops, and global export. Keys need not be listed in the CR.
			finalPolicy += generateDefaultTransitPolicy()

			for _, key := range engine.Keys {
				if err := r.reconcileTransitKey(ctx, namespace, m.Name, key); err != nil {
					r.logger.Error().Str("namespace", namespace).Str("user", m.Name).
						Str("key", key.Name).Err(err).Msg("Failed reconciling transit key")
					transitFailures = append(transitFailures,
						fmt.Sprintf("reconciling transit key %q: %v", key.Name, err))
					continue
				}
			}
		}
	}

	// Always publish the membership policy so the OIDC role's token_policies reference
	// exists. When no engines/paths produced rules (engines: [] or kv paths: []),
	// use a comment-only policy — OpenBao rejects an empty body but implicit-deny still applies.
	policyName := r.getSafeUser(m.Name) + "-policy"
	policyBody := membershipPolicyDocument(finalPolicy)
	if err := r.vault.PutPolicy(ctx, namespace, policyName, policyBody); err != nil {
		r.logger.Error().Str("namespace", namespace).Str("user", m.Name).
			Err(err).Msg("Failed to create policy")
		mStatus.Status = "Failed"
		mStatus.Reason = buildMembershipReason(kvFailures, transitFailures,
			fmt.Sprintf("policy creation failed: %v", err))
		return mStatus
	}
	r.logger.Info().Str("namespace", ns.Name).Str("user", m.Name).
		Bool("deny_only_policy", finalPolicy == "").
		Msg("Successfully created policy")

	// Step 4 — Enable OIDC
	if err := r.vault.EnableOIDC(ctx, namespace); err != nil {
		r.logger.Error().Str("namespace", namespace).Err(err).Msg("Failed to enable OIDC")
		mStatus.Status = "Failed"
		mStatus.Reason = buildMembershipReason(kvFailures, transitFailures,
			fmt.Sprintf("enabling OIDC: %v", err))
		return mStatus
	}
	r.logger.Info().Str("namespace", ns.Name).Msg("Successfully enabled OIDC")

	// Step 5 — Configure OIDC
	if err := r.vault.ConfigureOIDC(ctx, namespace, m.Name); err != nil {
		r.logger.Error().Str("namespace", namespace).Err(err).Msg("Failed to configure OIDC")
		mStatus.Status = "Failed"
		mStatus.Reason = buildMembershipReason(kvFailures, transitFailures,
			fmt.Sprintf("configuring OIDC: %v", err))
		return mStatus
	}
	r.logger.Info().Str("namespace", ns.Name).Msg("Successfully configured OIDC")

	// Step 6 — Create OIDC role (tenant host when externalIP is set, else OPENBAO_URL)
	if err := r.vault.CreateOIDCRole(ctx, namespace, m.Name, r.openBaoBaseURL(ns)); err != nil {
		r.logger.Error().Str("namespace", namespace).Str("user", m.Name).
			Err(err).Msg("Failed to create OIDC role")
		mStatus.Status = "Failed"
		mStatus.Reason = buildMembershipReason(kvFailures, transitFailures,
			fmt.Sprintf("creating OIDC role: %v", err))
		return mStatus
	}
	r.logger.Info().Str("namespace", ns.Name).Str("user", m.Name).Msg("Successfully created OIDC role")

	if len(kvFailures) > 0 || len(transitFailures) > 0 {
		mStatus.Status = "Failed"
		mStatus.Reason = buildMembershipReason(kvFailures, transitFailures, "")
		r.logger.Warn().
			Str("user", m.Name).
			Str("reason", mStatus.Reason).
			Msg("Membership finished with partial engine failures (policy and OIDC succeeded)")
		return mStatus
	}

	r.logger.Info().Str("user", m.Name).Msg("Membership processed successfully")
	return mStatus
}

// reconcileTransitKey provisions a transit key from the CR: create if missing, reconcile tunable config if present.
// Immutable fields (keyType, derived, convergentEncryption) apply at creation only.
func (r *ReconcilerService) reconcileTransitKey(
	ctx context.Context,
	namespace, user string,
	key v1alpha1.TransitKey,
) error {
	r.logger.Info().
		Str("namespace", namespace).
		Str("user", user).
		Str("key", key.Name).
		Msg("Reconciling transit key")

	createOpts := keyConfigToCreateOptions(key.KeyConfig)
	configOpts := keyConfigToConfigOptions(key.KeyConfig)

	state, err := r.vault.ReadTransitKey(ctx, namespace, key.Name)
	if err != nil {
		return err
	}
	if state.Exists {
		return r.reconcileExistingTransitKey(ctx, namespace, user, key, configOpts, state)
	}

	if err := validateTransitKeyCreateOptions(createOpts); err != nil {
		return fmt.Errorf("transit key %q: %w", key.Name, err)
	}

	if err := r.vault.CreateTransitKey(ctx, namespace, key.Name, createOpts); err != nil {
		return err
	}

	logTransitKeyCreationConfig(r.logger, namespace, key.Name, createOpts)

	state, err = r.vault.ReadTransitKey(ctx, namespace, key.Name)
	if err != nil {
		return err
	}
	if err := r.applyTransitKeyConfig(ctx, namespace, key.Name, configOpts, state.LatestVersion); err != nil {
		return err
	}
	if err := r.vault.SetTransitKeyCreatedTimeLedger(ctx, namespace, key.Name); err != nil {
		return err
	}
	r.logger.Info().
		Str("namespace", namespace).
		Str("user", user).
		Str("key", key.Name).
		Msg("Created transit key successfully")
	return nil
}

// reconcileExistingTransitKey ensures ledger tracking and reconciles tunable keyConfig fields.
func (r *ReconcilerService) reconcileExistingTransitKey(
	ctx context.Context,
	namespace, user string,
	key v1alpha1.TransitKey,
	configOpts openbao.TransitKeyConfigOptions,
	state openbao.TransitKeyState,
) error {
	provisioned, err := r.vault.GetProvisionedTransitKeyNames(ctx, namespace)
	if err != nil {
		return err
	}
	if _, hasLedger := provisioned[key.Name]; !hasLedger {
		if err := r.vault.SetTransitKeyCreatedTimeLedger(ctx, namespace, key.Name); err != nil {
			return err
		}
		r.logger.Info().
			Str("namespace", namespace).
			Str("user", user).
			Str("key", key.Name).
			Msg("Transit key already exists; created ledger entry")
	}

	if err := r.applyTransitKeyConfig(ctx, namespace, key.Name, configOpts, state.LatestVersion); err != nil {
		return err
	}

	r.logger.Info().
		Str("namespace", namespace).
		Str("user", user).
		Str("key", key.Name).
		Msg("Transit key already exists; reconciled tunable keyConfig")
	return nil
}

func (r *ReconcilerService) applyTransitKeyConfig(
	ctx context.Context,
	namespace, keyName string,
	opts openbao.TransitKeyConfigOptions,
	latestVersion int,
) error {
	if opts.Exportable == nil && opts.DeletionAllowed == nil && opts.AutoRotationPeriod == "" &&
		opts.MinEncryptionVersion == nil && opts.MinDecryptionVersion == nil {
		return nil
	}
	if err := validateTransitKeyConfigOptions(opts, latestVersion); err != nil {
		return fmt.Errorf("transit key %q: %w", keyName, err)
	}
	return r.vault.UpdateTransitKeyConfig(ctx, namespace, keyName, opts)
}

func logTransitKeyCreationConfig(logger zerolog.Logger, namespace, keyName string, opts openbao.TransitKeyCreateOptions) {
	log := logger.Info().Str("namespace", namespace).Str("key", keyName)
	if opts.KeyType != "" {
		log = log.Str("keyType", opts.KeyType)
	}
	if opts.Derived {
		log = log.Bool("derived", true)
	}
	if opts.ConvergentEncryption {
		log = log.Bool("convergentEncryption", true)
	}
	log.Msg("Transit key created with keyConfig settings applied at creation time")
}

func keyConfigToCreateOptions(cfg *v1alpha1.KeyConfig) openbao.TransitKeyCreateOptions {
	if cfg == nil {
		return openbao.TransitKeyCreateOptions{}
	}
	return openbao.TransitKeyCreateOptions{
		KeyType:              cfg.KeyType,
		Derived:              cfg.Derived,
		ConvergentEncryption: cfg.ConvergentEncryption,
	}
}

func keyConfigToConfigOptions(cfg *v1alpha1.KeyConfig) openbao.TransitKeyConfigOptions {
	// Default deletionAllowed=false when omitted. Catalyst/portal sends true explicitly when delete is intended.
	deletionAllowed := false
	if cfg != nil && cfg.DeletionAllowed != nil {
		deletionAllowed = *cfg.DeletionAllowed
	}
	opts := openbao.TransitKeyConfigOptions{
		DeletionAllowed: &deletionAllowed,
	}
	if cfg == nil {
		return opts
	}
	opts.Exportable = cfg.Exportable
	opts.AutoRotationPeriod = cfg.AutoRotationPeriod
	opts.MinEncryptionVersion = cfg.MinEncryptionVersion
	opts.MinDecryptionVersion = cfg.MinDecryptionVersion
	return opts
}

// validateTransitKeyCreateOptions mirrors OpenBao transit key creation rules.
func validateTransitKeyCreateOptions(opts openbao.TransitKeyCreateOptions) error {
	if opts.ConvergentEncryption && !opts.Derived {
		return fmt.Errorf("convergent encryption requires derivation to be enabled")
	}
	return nil
}

// validateTransitKeyConfigOptions checks tunable keyConfig before POST .../config.
// minEncryptionVersion 0 means "use latest" in OpenBao.
// deletionAllowed is reversible (true→false allowed); exportable true→false is blocked via constraint
func validateTransitKeyConfigOptions(opts openbao.TransitKeyConfigOptions, latestVersion int) error {
	if opts.MinDecryptionVersion != nil {
		if *opts.MinDecryptionVersion < 1 {
			return fmt.Errorf("minDecryptionVersion must be >= 1")
		}
		if latestVersion > 0 && *opts.MinDecryptionVersion > latestVersion {
			return fmt.Errorf("minDecryptionVersion %d exceeds latest key version %d", *opts.MinDecryptionVersion, latestVersion)
		}
	}
	if opts.MinEncryptionVersion != nil {
		minEnc := *opts.MinEncryptionVersion
		if minEnc != 0 {
			if opts.MinDecryptionVersion != nil && minEnc < *opts.MinDecryptionVersion {
				return fmt.Errorf("minEncryptionVersion must be 0 (latest) or >= minDecryptionVersion")
			}
			if latestVersion > 0 && minEnc > latestVersion {
				return fmt.Errorf("minEncryptionVersion %d exceeds latest key version %d", minEnc, latestVersion)
			}
		}
	}
	return nil
}

// buildIstioRoutingReason records namespace-level Step G failures (IstioPaaS,
// IPAddressPool, Gateway, VirtualService) in status.reason.
func buildIstioRoutingReason(result networking.IstioRoutingResult, err error) string {
	var failed []string
	if !result.NamespaceReady {
		failed = append(failed, "namespace")
	}
	if !result.IPAddressPoolReady {
		failed = append(failed, "IPAddressPool")
	}
	if !result.IstioPaaSReady {
		failed = append(failed, "IstioPaaS")
	}
	if !result.GatewayReady {
		failed = append(failed, "Gateway")
	}
	if !result.VirtualServiceReady {
		failed = append(failed, "VirtualService")
	}
	if len(failed) == 0 {
		return fmt.Sprintf("Istio routing reconciliation failed: %v", err)
	}
	return fmt.Sprintf("Istio routing reconciliation failed (%s): %v", strings.Join(failed, ", "), err)
}

// buildMembershipReason combines KV failures, transit failures, and an optional
// extra message into a single human-readable reason string. Each category is
// labelled so it is immediately clear which engine produced the error.
func buildMembershipReason(kvFailures, transitFailures []string, extra string) string {
	var parts []string
	if len(kvFailures) > 0 {
		parts = append(parts, "KV: "+strings.Join(kvFailures, "; "))
	}
	if len(transitFailures) > 0 {
		parts = append(parts, "Transit: "+strings.Join(transitFailures, "; "))
	}
	if extra != "" {
		parts = append(parts, extra)
	}
	return strings.Join(parts, " | ")
}

// emptyMembershipPolicy is a non-empty comment-only ACL document. OpenBao rejects
// PutPolicy with an empty body ("policy parameter not supplied or empty") but accepts
// a comment-only policy, which grants no path capabilities (implicit deny).
const emptyMembershipPolicy = "# No engines configured; implicit deny until engines are added to the CR.\n"

func membershipPolicyDocument(finalPolicy string) string {
	if finalPolicy != "" {
		return finalPolicy
	}
	return emptyMembershipPolicy
}

// generatePolicyRule builds the OpenBao KV v2 policy stanzas for a given mount
// path and the set of verbs granted in the CR. The path prefixes map to
// distinct KV v2 operations:
//
//	<mount>/metadata    – "list"   (enumerate keys at mount root, LIST verb; UI Secrets tab)
//	<mount>/metadata/* – "list"   (enumerate nested keys, LIST verb)
//	                     "read"   (version history/dropdown in UI, READ verb)
//	                     "delete" (hard-delete all versions + metadata, DELETE verb)
//	<mount>/data/*     – create / read / update / delete  (soft-delete latest version)
//	<mount>/delete/*   – "update" (soft-delete specific versions, DELETE verb)
//	<mount>/undelete/* – "update" (restore specific versions, DELETE verb)
//	<mount>/destroy/*  – "update" (permanently destroy specific versions, DELETE verb)
//
// LIST is on metadata (not <mount>/* or data/*): KV v2 rejects LIST on the mount root
// ("Invalid path for a versioned K/V secrets engine").
// UPDATE verb intentionally does not grant metadata update — custom metadata
// management (max_versions, CAS, delete_version_after) is not exposed to end users.
// Only stanzas required by the requested verbs are emitted.
func generatePolicyRule(mountPath string, verbs []string) string {
	verbSet := make(map[string]bool, len(verbs))
	for _, v := range verbs {
		verbSet[strings.ToLower(v)] = true
	}

	policy := ""

	// KV v2 root listing (UI Secrets tab / bao kv list <mount>) uses LIST on .../metadata.
	if verbSet["list"] {
		policy += fmt.Sprintf("path \"%s/metadata\" {\n  capabilities = [\"list\"]\n}\n", mountPath)
	}

	// CRUD operations go on the data path; order is kept deterministic
	var dataCaps []string
	for _, v := range []string{"create", "read", "update", "delete"} {
		if verbSet[v] {
			dataCaps = append(dataCaps, v)
		}
	}
	if len(dataCaps) > 0 {
		policy += fmt.Sprintf("path \"%s/data/*\" {\n  capabilities = [%s]\n}\n",
			mountPath, quoteList(dataCaps))
	}

	// metadata/* path:
	//   LIST verb → "list"   enumerate nested secret keys
	//   READ verb → "read"   version history dropdown in the UI
	//   DELETE verb → "delete" hard-delete of all versions + metadata
	// UPDATE verb intentionally does NOT grant metadata update.
	var metaCaps []string
	if verbSet["list"] {
		metaCaps = append(metaCaps, "list")
	}
	for _, v := range []string{"read", "delete"} {
		if verbSet[v] {
			metaCaps = append(metaCaps, v)
		}
	}
	if len(metaCaps) > 0 {
		policy += fmt.Sprintf("path \"%s/metadata/*\" {\n  capabilities = [%s]\n}\n",
			mountPath, quoteList(metaCaps))
	}

	// DELETE verb enables version-specific operations.
	// These endpoints use POST/PUT (not HTTP DELETE), so they require "update" capability.
	if verbSet["delete"] {
		policy += fmt.Sprintf("path \"%s/delete/*\" {\n  capabilities = [\"update\"]\n}\n", mountPath)
		policy += fmt.Sprintf("path \"%s/undelete/*\" {\n  capabilities = [\"update\"]\n}\n", mountPath)
		policy += fmt.Sprintf("path \"%s/destroy/*\" {\n  capabilities = [\"update\"]\n}\n", mountPath)
	}

	return policy
}

// generateDefaultTransitPolicy returns the shared transit ACL for membership and
// catalyst-policy: create/read/update/delete/list on keys (hard-delete included),
// key config update, soft-delete/restore, rotate/trim, crypto ops, and global export.
// Keys are managed via OpenBao APIs (not required in the CR).
func generateDefaultTransitPolicy() string {
	return `path "transit/keys/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}

path "transit/keys/+/config" {
  capabilities = ["update"]
}

path "transit/keys/+/soft-delete" {
  capabilities = ["delete"]
}

path "transit/keys/+/soft-delete-restore" {
  capabilities = ["update"]
}

path "transit/keys/+/rotate" {
  capabilities = ["update"]
}

path "transit/keys/+/trim" {
  capabilities = ["update"]
}

path "transit/encrypt/*" {
  capabilities = ["update"]
}

path "transit/decrypt/*" {
  capabilities = ["update"]
}

path "transit/rewrap/*" {
  capabilities = ["update"]
}

path "transit/datakey/plaintext/*" {
  capabilities = ["update"]
}

path "transit/datakey/wrapped/*" {
  capabilities = ["update"]
}

path "transit/sign/*" {
  capabilities = ["update"]
}

path "transit/hmac/*" {
  capabilities = ["update"]
}

path "transit/verify/*" {
  capabilities = ["update"]
}

path "transit/export/+/*" {
  capabilities = ["read"]
}

path "transit/export/+/*/*" {
  capabilities = ["read"]
}

`
}

// convert go slice to vault policy syntax with lowercase letters
func quoteList(items []string) string {
	out := ""
	for i, v := range items {
		// Add item in lowercase with quotes → "read"
		out += fmt.Sprintf(`"%s"`, strings.ToLower(v))

		// Add comma if not last
		if i < len(items)-1 {
			out += ","
		}
	}
	return out
}

// openbaoSafeUser matches the historical getSafeUser normalization (shared with defaultVaultOps).
func openbaoSafeUser(user string) string {
	safeUser := strings.Split(user, "@")[0]
	safeUser = strings.ReplaceAll(safeUser, ".", "-")
	return strings.ToLower(safeUser)
}

func (r *ReconcilerService) getSafeUser(user string) string {
	return openbaoSafeUser(user)
}

// catalystTokenSecretNameSource is the legacy minit Secret name (existing catalyst).
func catalystTokenSecretNameSource(opnsName string) string {
	return catalystTokenSecretPrefixSource + opnsName
}

// catalystTokenSecretNameDest is the destination / CRD status Secret name (vaultx-api).
func catalystTokenSecretNameDest(opnsName string) string {
	return catalystTokenSecretPrefixDest + opnsName
}

// tokenMetadataConfigMapName matches vaultx-api tokenstore.ConfigMapName (vaultx-<opns>-tokens).
func tokenMetadataConfigMapName(opnsName string) string {
	return "vaultx-" + opnsName + "-tokens"
}

func catalystTokenSecretDataKey(opnsName string) string {
	return "token-" + opnsName
}

func catalystTokenDisplayName(opnsName string) string {
	return catalystPolicyName + "-" + opnsName
}

// reconcileVaultxPresetPolicies upserts the four platform policies VaultX may
// bind on customer tokens. Uses PutPolicy every reconcile (same as catalyst-policy)
// — do not DeletePolicy first: these are stable names, and deleting would break
// tokens already bound to them. Body tracks CR KV mounts so ACL stays current.
func (r *ReconcilerService) reconcileVaultxPresetPolicies(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) error {
	presets := []struct {
		name string
		body string
	}{
		{vaultxSecretsReadPolicy, generateVaultxSecretsReadPolicy(ns)},
		{vaultxSecretsAdminPolicy, generateVaultxSecretsAdminPolicy(ns)},
		{vaultxKeysReadPolicy, generateVaultxKeysReadPolicy()},
		{vaultxKeysAdminPolicy, generateVaultxKeysAdminPolicy()},
	}
	for _, p := range presets {
		if err := r.vault.PutPolicy(ctx, ns.Name, p.name, p.body); err != nil {
			return fmt.Errorf("put %s: %w", p.name, err)
		}
		r.logger.Info().Str("namespace", ns.Name).Str("policy", p.name).Msg("upserted vaultx preset policy")
	}
	return nil
}

// generateVaultxSecretsReadPolicy: list+read on every CR KV mount (not transit-metadata).
func generateVaultxSecretsReadPolicy(ns *v1alpha1.OpenBaoNamespace) string {
	verbs := []string{"list", "read"}
	var b strings.Builder
	for mount := range desiredKVEngines(ns) {
		if mount == openbao.TransitMetadataKVMount {
			continue
		}
		b.WriteString(generatePolicyRule(mount, verbs))
	}
	return membershipPolicyDocument(b.String())
}

// generateVaultxSecretsAdminPolicy: full KV CRUDL (incl. soft-delete / destroy) on CR KV mounts.
func generateVaultxSecretsAdminPolicy(ns *v1alpha1.OpenBaoNamespace) string {
	verbs := []string{"create", "read", "update", "delete", "list"}
	var b strings.Builder
	for mount := range desiredKVEngines(ns) {
		if mount == openbao.TransitMetadataKVMount {
			continue
		}
		b.WriteString(generatePolicyRule(mount, verbs))
	}
	return membershipPolicyDocument(b.String())
}

// generateVaultxKeysReadPolicy: use existing keys (encrypt/decrypt/sign/…) + read/list
// key metadata; no create/rotate/config/export/hard-delete.
func generateVaultxKeysReadPolicy() string {
	return membershipPolicyDocument(`path "transit/keys/*" {
  capabilities = ["read", "list"]
}

path "transit/encrypt/*" {
  capabilities = ["update"]
}

path "transit/decrypt/*" {
  capabilities = ["update"]
}

path "transit/rewrap/*" {
  capabilities = ["update"]
}

path "transit/sign/*" {
  capabilities = ["update"]
}

path "transit/hmac/*" {
  capabilities = ["update"]
}

path "transit/verify/*" {
  capabilities = ["update"]
}

path "transit/datakey/wrapped/*" {
  capabilities = ["update"]
}

`)
}

// generateVaultxKeysAdminPolicy: full transit key ops (hard-delete, config, crypto, export).
func generateVaultxKeysAdminPolicy() string {
	return membershipPolicyDocument(generateDefaultTransitPolicy())
}

// generateCatalystTokenManagementPolicy grants VaultX provisioning token APIs
// (create/renew/revoke/list accessors + policy list). sudo on create-orphan is
// required to bind policies other than catalyst-policy; sudo on accessors is
// required to list. Not granted to customer memberships.
func generateCatalystTokenManagementPolicy() string {
	return `path "auth/token/create" {
  capabilities = ["create", "update", "sudo"]
}

path "auth/token/create-orphan" {
  capabilities = ["create", "update", "sudo"]
}

path "auth/token/lookup-accessor" {
  capabilities = ["update"]
}

path "auth/token/renew-accessor" {
  capabilities = ["update"]
}

path "auth/token/revoke-accessor" {
  capabilities = ["update"]
}

path "auth/token/accessors" {
  capabilities = ["list", "sudo"]
}

path "sys/policies/acl" {
  capabilities = ["list"]
}

`
}

// generateCatalystPolicy builds Catalyst ACL: full CRUD+list on every desired KV
// mount (excluding transit-metadata), the shared transit ACL, plus token-management
// paths for VaultX provisioning APIs.
func generateCatalystPolicy(ns *v1alpha1.OpenBaoNamespace) string {
	var b strings.Builder

	fullKVVerbs := []string{"create", "read", "update", "delete", "list"}
	for mount := range desiredKVEngines(ns) {
		if mount == openbao.TransitMetadataKVMount {
			continue
		}
		b.WriteString(generatePolicyRule(mount, fullKVVerbs))
	}

	if namespaceHasTransitEngine(ns) {
		b.WriteString(generateDefaultTransitPolicy())
	}
	b.WriteString(generateCatalystTokenManagementPolicy())

	return membershipPolicyDocument(b.String())
}

func catalystTokenSecretOwnerRef(ns *v1alpha1.OpenBaoNamespace) metav1.OwnerReference {
	return metav1.OwnerReference{
		APIVersion: v1alpha1.GroupVersion.String(),
		Kind:       "OpenBaoNamespace",
		Name:       ns.Name,
		UID:        ns.UID,
		Controller: boolPtr(true),
	}
}

// reconcileCatalystAccess ensures catalyst-policy, an orphan periodic token, and
// Secrets on source (legacy name tcx-vaultx-catalyst-token-<opns> in OPNS ns) and
// destination (vaultx-tcx-token-<opns> in vaultx-<opns> for vaultx-api). Token create
// is skipped when the source Secret already has a non-empty token; destination is
// always mirrored from source.
func (r *ReconcilerService) reconcileCatalystAccess(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) error {
	if r.sourceClient == nil {
		r.logger.Warn().Str("namespace", ns.Name).Msg("source K8s client nil; skipping catalyst access reconcile")
		return nil
	}

	secretNS := ns.Namespace
	if strings.TrimSpace(secretNS) == "" {
		return fmt.Errorf("OpenBaoNamespace %s has empty metadata.namespace; cannot create catalyst token Secret", ns.Name)
	}

	policyBody := generateCatalystPolicy(ns)
	if err := r.vault.PutPolicy(ctx, ns.Name, catalystPolicyName, policyBody); err != nil {
		return fmt.Errorf("put %s: %w", catalystPolicyName, err)
	}

	sourceSecretName := catalystTokenSecretNameSource(ns.Name)
	destSecretName := catalystTokenSecretNameDest(ns.Name)
	dataKey := catalystTokenSecretDataKey(ns.Name)
	ownerRef := catalystTokenSecretOwnerRef(ns)
	labels := catalystTokenSecretLabels(ns.Name)

	// Source only uses the legacy name. Ops should delete any interim
	// vaultx-tcx-token-<opns> Secrets on source so missing legacy → create/409/rotate.
	existing, getErr := r.sourceClient.CoreV1().Secrets(secretNS).Get(ctx, sourceSecretName, metav1.GetOptions{})
	secretMissing := apierrors.IsNotFound(getErr)
	if getErr == nil {
		if tok := string(existing.Data[dataKey]); strings.TrimSpace(tok) != "" {
			if !hasOwnerRef(existing.OwnerReferences, ownerRef) {
				existing.OwnerReferences = append(existing.OwnerReferences, ownerRef)
				if _, updErr := r.sourceClient.CoreV1().Secrets(secretNS).Update(ctx, existing, metav1.UpdateOptions{}); updErr != nil {
					return fmt.Errorf("update catalyst token Secret ownerRef %s/%s: %w", secretNS, sourceSecretName, updErr)
				}
			}
			r.logger.Info().
				Str("namespace", ns.Name).
				Str("secret_namespace", secretNS).
				Str("secret", sourceSecretName).
				Msg("catalyst token Secret already present on source; skipping token create")
			return r.mirrorCatalystTokenToDest(ctx, ns.Name, destSecretName, dataKey, tok, labels)
		}
	} else if !secretMissing {
		return fmt.Errorf("get catalyst token Secret %s/%s: %w", secretNS, sourceSecretName, getErr)
	}

	// vaultx-api writes token ConfigMaps into vaultx-<opns> on the destination
	// cluster; ensure that namespace exists before calling create.
	if r.destClient != nil {
		destNS := networking.DestinationK8sNamespace(ns.Name)
		if err := ensureDestinationNamespace(ctx, r.destClient, destNS); err != nil {
			return fmt.Errorf("ensure destination namespace %s before vaultx-api create: %w", destNS, err)
		}
	}

	token, err := r.createCatalystToken(ctx, ns.Name)
	if err != nil {
		return fmt.Errorf("create catalyst orphan token: %w", err)
	}

	if err := upsertCatalystTokenSecret(ctx, r.sourceClient, secretNS, sourceSecretName, dataKey, token, labels, []metav1.OwnerReference{ownerRef}); err != nil {
		_ = r.vault.RevokeOrphanToken(ctx, ns.Name, token)
		return fmt.Errorf("upsert source catalyst token Secret %s/%s: %w", secretNS, sourceSecretName, err)
	}
	r.logger.Info().Str("secret", sourceSecretName).Str("secret_namespace", secretNS).Str("namespace", ns.Name).Msg("upserted source catalyst token Secret")

	if err := r.mirrorCatalystTokenToDest(ctx, ns.Name, destSecretName, dataKey, token, labels); err != nil {
		_ = r.vault.RevokeOrphanToken(ctx, ns.Name, token)
		return err
	}
	return nil
}

// createCatalystToken creates the catalyst orphan token only via vaultx-api
// (root Bearer + catalyst-policy). There is no direct OpenBao create path.
func (r *ReconcilerService) createCatalystToken(ctx context.Context, opns string) (string, error) {
	if strings.TrimSpace(r.vaultxAPIURL) == "" {
		return "", fmt.Errorf("vaultxApiURL is required to create catalyst token")
	}
	if strings.TrimSpace(r.openBaoRootToken) == "" {
		return "", fmt.Errorf("OpenBao root token is required to create catalyst token via vaultx-api")
	}
	return r.createCatalystTokenViaVaultxAPI(ctx, opns)
}

func (r *ReconcilerService) createCatalystTokenViaVaultxAPI(ctx context.Context, opns string) (string, error) {
	name := catalystTokenDisplayName(opns)
	base := strings.TrimRight(r.vaultxAPIURL, "/")
	createURL := fmt.Sprintf("%s/vaultx/%s/tokens", base, opns)
	payload, err := json.Marshal(map[string]string{
		"name":   name,
		"policy": catalystPolicyName,
		"expiry": catalystTokenPeriod,
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, createURL, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+r.openBaoRootToken)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("vaultx-api create token: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	// Source Secret empty/missing but managed name still live in OpenBao/CM → heal via rotate.
	if resp.StatusCode == http.StatusConflict {
		r.logger.Warn().
			Str("namespace", opns).
			Str("token_name", name).
			Msg("catalyst token is live in OpenBao but missing at source Secret; rotating to refill Secrets")
		return r.rotateCatalystTokenViaVaultxAPI(ctx, opns, name)
	}
	if resp.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("vaultx-api create token: status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	token, err := parseVaultxTokenResponse(body)
	if err != nil {
		return "", fmt.Errorf("vaultx-api create token: %w", err)
	}
	r.logger.Info().Str("namespace", opns).Str("url", createURL).Msg("created catalyst token via vaultx-api")
	return token, nil
}

func (r *ReconcilerService) rotateCatalystTokenViaVaultxAPI(ctx context.Context, opns, tokenName string) (string, error) {
	url := fmt.Sprintf("%s/vaultx/%s/tokens/%s/rotate", strings.TrimRight(r.vaultxAPIURL, "/"), opns, tokenName)
	payload, err := json.Marshal(map[string]string{
		"policy": catalystPolicyName,
		"expiry": catalystTokenPeriod,
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+r.openBaoRootToken)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("vaultx-api rotate token: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("vaultx-api rotate token: status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	token, err := parseVaultxTokenResponse(body)
	if err != nil {
		return "", fmt.Errorf("vaultx-api rotate token: %w", err)
	}
	r.logger.Info().Str("namespace", opns).Str("token_name", tokenName).Str("url", url).Msg("rotated catalyst token via vaultx-api")
	return token, nil
}

func parseVaultxTokenResponse(body []byte) (string, error) {
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", fmt.Errorf("decode: %w", err)
	}
	if strings.TrimSpace(out.Token) == "" {
		return "", fmt.Errorf("empty token in response")
	}
	return out.Token, nil
}

// RotateAllTcxTokens lists all OpenBaoNamespace CRs and rotates each catalyst
// token via vaultx-api, writing source+dest Secrets. Per-OPNS failures are
// retried up to tcxRotateAttempts then logged; other OPNS continue. Always
// returns a summary (caller should HTTP 200).
func (r *ReconcilerService) RotateAllTcxTokens(ctx context.Context) TcxBulkRotateResult {
	result := TcxBulkRotateResult{}
	if r.sourceDyn == nil {
		msg := "source dynamic client nil; cannot list OpenBaoNamespaces for TCX rotate"
		r.logger.Error().Msg(msg)
		result.Failed = 1
		result.Errors = append(result.Errors, msg)
		return result
	}
	if r.sourceClient == nil {
		msg := "source K8s client nil; cannot update catalyst Secrets"
		r.logger.Error().Msg(msg)
		result.Failed = 1
		result.Errors = append(result.Errors, msg)
		return result
	}
	if strings.TrimSpace(r.vaultxAPIURL) == "" || strings.TrimSpace(r.openBaoRootToken) == "" {
		msg := "vaultxApiURL/root token required for bulk TCX rotate"
		r.logger.Error().Msg(msg)
		result.Failed = 1
		result.Errors = append(result.Errors, msg)
		return result
	}

	list, err := r.sourceDyn.Resource(openBaoNamespaceGVR).Namespace(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		msg := fmt.Sprintf("list OpenBaoNamespaces: %v", err)
		r.logger.Error().Err(err).Msg("bulk TCX rotate: list failed")
		result.Failed = 1
		result.Errors = append(result.Errors, msg)
		return result
	}

	r.logger.Info().Int("count", len(list.Items)).Msg("bulk TCX rotate: listed OpenBaoNamespaces")
	for _, item := range list.Items {
		opns := item.GetName()
		secretNS := item.GetNamespace()
		uid := item.GetUID()
		if err := r.rotateOneTcxTokenWithRetry(ctx, opns, secretNS, uid); err != nil {
			msg := fmt.Sprintf("%s/%s: %v", secretNS, opns, err)
			r.logger.Error().Err(err).Str("namespace", opns).Str("secret_namespace", secretNS).Msg("bulk TCX rotate: rotate failed after retries; continuing")
			result.Failed++
			result.Errors = append(result.Errors, msg)
			continue
		}
		result.Rotated++
	}
	r.logger.Info().Int("rotated", result.Rotated).Int("failed", result.Failed).Msg("bulk TCX rotate finished")
	return result
}

func (r *ReconcilerService) rotateOneTcxTokenWithRetry(ctx context.Context, opns, secretNS string, uid types.UID) error {
	var lastErr error
	backoff := 100 * time.Millisecond
	for attempt := 1; attempt <= tcxRotateAttempts; attempt++ {
		err := r.rotateOneTcxToken(ctx, opns, secretNS, uid)
		if err == nil {
			return nil
		}
		lastErr = err
		r.logger.Warn().
			Err(err).
			Str("namespace", opns).
			Int("attempt", attempt).
			Int("max_attempts", tcxRotateAttempts).
			Msg("bulk TCX rotate: attempt failed")
		if attempt < tcxRotateAttempts {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoff):
			}
			backoff *= 2
		}
	}
	return lastErr
}

func (r *ReconcilerService) rotateOneTcxToken(ctx context.Context, opns, secretNS string, uid types.UID) error {
	tokenName := catalystTokenDisplayName(opns)
	token, err := r.rotateCatalystTokenViaVaultxAPI(ctx, opns, tokenName)
	if err != nil {
		return err
	}

	sourceSecretName := catalystTokenSecretNameSource(opns)
	destSecretName := catalystTokenSecretNameDest(opns)
	dataKey := catalystTokenSecretDataKey(opns)
	labels := catalystTokenSecretLabels(opns)
	ownerRef := metav1.OwnerReference{
		APIVersion: v1alpha1.GroupVersion.String(),
		Kind:       "OpenBaoNamespace",
		Name:       opns,
		UID:        uid,
		Controller: boolPtr(true),
	}

	if strings.TrimSpace(secretNS) == "" {
		return fmt.Errorf("OpenBaoNamespace %s has empty metadata.namespace", opns)
	}
	if err := upsertCatalystTokenSecret(ctx, r.sourceClient, secretNS, sourceSecretName, dataKey, token, labels, []metav1.OwnerReference{ownerRef}); err != nil {
		return fmt.Errorf("upsert source Secret: %w", err)
	}
	if err := r.mirrorCatalystTokenToDest(ctx, opns, destSecretName, dataKey, token, labels); err != nil {
		return err
	}
	r.logger.Info().
		Str("namespace", opns).
		Str("secret_namespace", secretNS).
		Str("source_secret", sourceSecretName).
		Str("dest_secret", destSecretName).
		Str("token_name", tokenName).
		Msg("bulk TCX rotate: rotated and updated Secrets")
	return nil
}

func catalystTokenSecretLabels(opnsName string) map[string]string {
	return map[string]string{
				"app.kubernetes.io/managed-by": "openbao-project",
		"openbao-project/opns":         opnsName,
				"openbao-project/purpose":      "catalyst-token",
	}
}

// mirrorCatalystTokenToDest ensures destination vaultx-<opns> has Secret
// vaultx-tcx-token-<opns> with the same token value as source (no ownerRef —
// OpenBaoNamespace CR lives on source only). Skips the write when dest already
// matches; does not validate the token against OpenBao.
func (r *ReconcilerService) mirrorCatalystTokenToDest(ctx context.Context, opnsName, destSecretName, dataKey, token string, labels map[string]string) error {
	if r.destClient == nil {
		r.logger.Warn().Str("namespace", opnsName).Msg("dest K8s client nil; skipping destination catalyst token Secret")
		return nil
	}
	destNS := networking.DestinationK8sNamespace(opnsName)
	if err := ensureDestinationNamespace(ctx, r.destClient, destNS); err != nil {
		return fmt.Errorf("ensure destination namespace %s: %w", destNS, err)
	}

	existing, err := r.destClient.CoreV1().Secrets(destNS).Get(ctx, destSecretName, metav1.GetOptions{})
	if err == nil {
		if cur := strings.TrimSpace(string(existing.Data[dataKey])); cur == strings.TrimSpace(token) {
			r.logger.Info().
				Str("secret", destSecretName).
				Str("secret_namespace", destNS).
				Str("namespace", opnsName).
				Msg("destination catalyst token Secret already matches source; skipping mirror")
			return nil
		}
	} else if !apierrors.IsNotFound(err) {
		return fmt.Errorf("get destination catalyst token Secret %s/%s: %w", destNS, destSecretName, err)
	}

	if err := upsertCatalystTokenSecret(ctx, r.destClient, destNS, destSecretName, dataKey, token, labels, nil); err != nil {
		return fmt.Errorf("upsert destination catalyst token Secret %s/%s: %w", destNS, destSecretName, err)
	}
	r.logger.Info().
		Str("secret", destSecretName).
		Str("secret_namespace", destNS).
		Str("namespace", opnsName).
		Msg("mirrored catalyst token Secret to destination")
	return nil
}

func ensureDestinationNamespace(ctx context.Context, client kubernetes.Interface, namespace string) error {
	_, err := client.CoreV1().Namespaces().Get(ctx, namespace, metav1.GetOptions{})
	if err == nil {
		return nil
	}
	if !apierrors.IsNotFound(err) {
		return err
	}
	_, createErr := client.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: namespace},
	}, metav1.CreateOptions{})
	if createErr != nil && !apierrors.IsAlreadyExists(createErr) {
		return createErr
	}
	return nil
}

func upsertCatalystTokenSecret(
	ctx context.Context,
	client kubernetes.Interface,
	namespace, secretName, dataKey, token string,
	labels map[string]string,
	ownerRefs []metav1.OwnerReference,
) error {
	existing, err := client.CoreV1().Secrets(namespace).Get(ctx, secretName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		secret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:            secretName,
				Namespace:       namespace,
				Labels:          labels,
				OwnerReferences: ownerRefs,
			},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{
				dataKey: []byte(token),
			},
		}
		_, createErr := client.CoreV1().Secrets(namespace).Create(ctx, secret, metav1.CreateOptions{})
		return createErr
	}
	if err != nil {
		return err
	}

	if existing.Data == nil {
		existing.Data = map[string][]byte{}
	}
	existing.Data[dataKey] = []byte(token)
	if existing.Labels == nil {
		existing.Labels = map[string]string{}
	}
	for k, v := range labels {
		existing.Labels[k] = v
	}
	for _, ref := range ownerRefs {
		if !hasOwnerRef(existing.OwnerReferences, ref) {
			existing.OwnerReferences = append(existing.OwnerReferences, ref)
		}
	}
	_, updErr := client.CoreV1().Secrets(namespace).Update(ctx, existing, metav1.UpdateOptions{})
	return updErr
}

func hasOwnerRef(refs []metav1.OwnerReference, want metav1.OwnerReference) bool {
	for _, r := range refs {
		if r.UID == want.UID && r.Kind == want.Kind && r.APIVersion == want.APIVersion && r.Name == want.Name {
			return true
		}
	}
	return false
}

// cleanupCatalystAccess removes the destination catalyst Secret only. It does not
// revoke the OpenBao token: deleting the OpenBao namespace removes tokens in that
// namespace, and revoke-on-cleanup caused finalize retries / terminating CRs when
// the namespace was already gone. Source Secret is left for ownerReference GC.
func (r *ReconcilerService) cleanupCatalystAccess(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) error {
	secretName := catalystTokenSecretNameDest(ns.Name)
	if r.destClient == nil {
		r.logger.Warn().Str("namespace", ns.Name).Msg("dest K8s client nil; skipping destination catalyst Secret cleanup")
		return nil
	}
	destNS := networking.DestinationK8sNamespace(ns.Name)
	delErr := r.destClient.CoreV1().Secrets(destNS).Delete(ctx, secretName, metav1.DeleteOptions{})
	if delErr != nil && !apierrors.IsNotFound(delErr) {
		return fmt.Errorf("delete destination catalyst token Secret %s/%s: %w", destNS, secretName, delErr)
	}
	r.logger.Info().
		Str("secret", secretName).
		Str("secret_namespace", destNS).
		Str("namespace", ns.Name).
		Msg("deleted destination catalyst token Secret; OpenBao token left for namespace delete")
	return nil
}

func (r *ReconcilerService) Cleanup(ctx context.Context, ns *v1alpha1.OpenBaoNamespace) error {
	r.logger.Info().Str("name", ns.Name).Msg("Cleanup triggered")

	// Drop destination catalyst Secret; do not revoke OpenBao token (namespace wipe covers it).
	if err := r.cleanupCatalystAccess(ctx, ns); err != nil {
		r.logger.Error().Err(err).Str("namespace", ns.Name).Msg("catalyst access cleanup failed")
		return err
	}

	if err := r.vault.DeleteNamespace(ctx, ns.Name); err != nil {
		r.logger.Error().Err(err).Str("namespace", ns.Name).
			Msg("Failed to delete OpenBao namespace")
		return err
	}

	// dashboard cleanup
	if err := r.db.Cleanup(ctx, ns); err != nil {
		r.logger.Error().Err(err).Msg("Dashboard Cleanup Failed")
		return err
	}
	if err := r.kmsdb.Cleanup(ctx, ns); err != nil {
		r.logger.Error().Err(err).Msg("Transit Dashboard Cleanup Failed")
		return err
	}

	// Prometheus recording rules cleanup
	if err := r.prometheusRules.Cleanup(ctx, ns); err != nil {
		r.logger.Error().Err(err).Msg("Prometheus recording rules cleanup failed")
		return err
	}

	// Istio routing cleanup (always when manager is wired — resources may exist from prior UNIQUE_INGRESS=true)
	if err := r.cleanupStaleIstioRouting(ctx, ns); err != nil {
		r.logger.Error().Err(err).Msg("Istio routing cleanup failed")
		return err
	}

	// rbac cleanup
	rbac, err := r.grafanaRBAC.GetGrafanaRBAC(ctx, ns)
	if err != nil {
		r.logger.Error().Err(err).Msg("Failed to get RBAC")
		return err
	}

	if rbac != nil {
		if err := r.grafanaRBAC.DeleteRoleAndBinding(
			ctx,
			rbac,
			r.grafanaRBAC.GetOpenBaoRoleName(ns.Name),
		); err != nil {
			r.logger.Error().Err(err).Msg("Failed to delete role,role binding")
			return err
		}
	}

	r.logger.Info().Str("namespace", ns.Name).Msg("OpenBao namespace deleted successfully")
	return nil
}

// hasEngineType reports whether any membership in the namespace spec declares
// an engine of the given type ("kv" or "transit").
func hasEngineType(ns *v1alpha1.OpenBaoNamespace, engineType string) bool {
	for _, m := range ns.Spec.Memberships {
		for _, e := range m.Engines {
			if e.Type == engineType {
				return true
			}
		}
	}
	return false
}
