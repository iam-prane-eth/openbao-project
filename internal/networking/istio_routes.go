package networking

import (
	"context"
	"fmt"
	"strings"

	v1alpha1 "openbao-project/pkg/apis/openbao-project/v1alpha1"

	"github.com/rs/zerolog"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

var (
	virtualServiceGVR = schema.GroupVersionResource{
		Group:    "networking.istio.io",
		Version:  "v1",
		Resource: "virtualservices",
	}
	gatewayGVR = schema.GroupVersionResource{
		Group:    "networking.istio.io",
		Version:  "v1",
		Resource: "gateways",
	}
	istioPaaSGVR = schema.GroupVersionResource{
		Group:    "paas.example.com",
		Version:  "v1alpha1",
		Resource: "istiopaas",
	}
	ipAddressPoolGVR = schema.GroupVersionResource{
		Group:    "metallb.io",
		Version:  "v1beta1",
		Resource: "ipaddresspools",
	}
)

const metallbSystemNamespace = "metallb-system"

// IstioRoutingResult records which destination-cluster routing resources reconciled successfully.
type IstioRoutingResult struct {
	NamespaceReady       bool
	IPAddressPoolReady   bool
	IstioPaaSReady       bool
	GatewayReady         bool
	VirtualServiceReady  bool
}

// RoutingLayerReady is true when Gateway and VirtualService both reconciled (used for partial-failure status URL).
func (r IstioRoutingResult) RoutingLayerReady() bool {
	return r.GatewayReady && r.VirtualServiceReady
}

// FullyReady is true when namespace, pool (or empty-IP skip), IstioPaaS, Gateway, and VirtualService all succeeded.
func (r IstioRoutingResult) FullyReady() bool {
	return r.NamespaceReady && r.IPAddressPoolReady && r.IstioPaaSReady && r.GatewayReady && r.VirtualServiceReady
}

// IstioRoutingReconciler reconciles MetalLB pool, IstioPaaS, Gateway, and VirtualService in the destination cluster.
type IstioRoutingReconciler interface {
	Reconcile(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) (IstioRoutingResult, error)
	Cleanup(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) error
}

type IstioRouteManager struct {
	Logger zerolog.Logger
	Dync   dynamic.Interface

	TLSCredentialName       string
	HostSuffix              string
	SelectorLabelKey        string
	SelectorLabelPrefix     string
	ClusterName             string // DESTINATION_CLUSTER_NAME — used in VirtualService name
	OpenBaoServiceName      string
	OpenBaoServiceNamespace string
	OpenBaoServicePort      int64
	IstioPaaSVersion        string
}

func (m *IstioRouteManager) Reconcile(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) (IstioRoutingResult, error) {
	var result IstioRoutingResult
	host := m.hostnameForOB(ob)

	k8sNS := destinationK8sNamespace(ob.Name)

	m.Logger.Info().
		Str("openbao_namespace", ob.Name).
		Str("k8s_namespace", k8sNS).
		Str("ip_address_pool", ipAddressPoolName(ob.Name)).
		Str("istio_paas", istioPaaSName(ob.Name)).
		Str("gateway", gatewayName(ob.Name)).
		Str("virtual_service", virtualServiceName(ob.Name)).
		Str("host", host).
		Msg("Istio routing reconcile started")

	if err := m.ensureNamespace(ctx, k8sNS); err != nil {
		return result, err
	}
	result.NamespaceReady = true

	if err := m.reconcileIPAddressPool(ctx, ob); err != nil {
		return result, err
	}
	result.IPAddressPoolReady = true

	if strings.TrimSpace(m.IstioPaaSVersion) == "" {
		return result, fmt.Errorf("ISTIO_VERSION is required to reconcile IstioPaaS")
	}

	istioPaaS := m.buildIstioPaaS(ob)
	if err := m.createOrUpdate(ctx, istioPaaSGVR, k8sNS, istioPaaS.GetName(), istioPaaS, "IstioPaaS"); err != nil {
		m.Logger.Error().Err(err).Str("namespace", k8sNS).Str("name", istioPaaS.GetName()).Msg("IstioPaaS create/update failed")
		return result, err
	}
	result.IstioPaaSReady = true

	gateway := m.buildGateway(ob)
	if err := m.createOrUpdate(ctx, gatewayGVR, k8sNS, gateway.GetName(), gateway, "Gateway"); err != nil {
		m.Logger.Error().Err(err).Str("namespace", k8sNS).Str("name", gateway.GetName()).Msg("Gateway create/update failed")
		return result, err
	}
	result.GatewayReady = true

	virtualService := m.buildVirtualService(ob)
	if err := m.createOrUpdate(ctx, virtualServiceGVR, k8sNS, virtualService.GetName(), virtualService, "VirtualService"); err != nil {
		m.Logger.Error().Err(err).Str("namespace", k8sNS).Str("name", virtualService.GetName()).Msg("VirtualService create/update failed")
		return result, err
	}
	result.VirtualServiceReady = true

	m.Logger.Info().
		Str("openbao_namespace", ob.Name).
		Str("k8s_namespace", k8sNS).
		Msg("Istio routing reconcile finished successfully")

	return result, nil
}

// ResolveStatusURL picks status.url from central openbaoURL vs per-tenant host based on CR spec and Istio outcome.
func ResolveStatusURL(
	centralURL string,
	hostSuffix string,
	clusterName string,
	ob *v1alpha1.OpenBaoNamespace,
	istioResult IstioRoutingResult,
	istioErr error,
) string {
	if usesCentralIngressForCR(ob) {
		return centralUIURL(centralURL, ob.Name)
	}
	if istioErr != nil {
		if istioResult.RoutingLayerReady() {
			return OpenBaoUIURL(ob, clusterName, hostSuffix)
		}
		return ""
	}
	
	if istioResult.FullyReady() {
		return OpenBaoUIURL(ob, clusterName, hostSuffix)
	}
	
	return ""
}

// ResolveStatusIngressVIP returns secret ingressVIP for central routing, or empty for per-tenant UI.
func ResolveStatusIngressVIP(secretIngressVIP string, ob *v1alpha1.OpenBaoNamespace) string {
	if usesCentralIngressForCR(ob) {
		return secretIngressVIP
	}
	return ""
}

// UsesCentralIngressForCR is true when spec.externalIP is empty.
// When externalIP is set, per-tenant Istio routing runs (private DNS via hostName).
// When publicIP is also set, IstioPaaS gets publicIP for public DNS as well.
func UsesCentralIngressForCR(ob *v1alpha1.OpenBaoNamespace) bool {
	return strings.TrimSpace(ob.Spec.ExternalIP) == ""
}

func usesCentralIngressForCR(ob *v1alpha1.OpenBaoNamespace) bool {
	return UsesCentralIngressForCR(ob)
}

func centralUIURL(baseURL, namespace string) string {
	return fmt.Sprintf("%s/ui/vault/auth?namespace=%s&with=oidc", strings.TrimRight(baseURL, "/"), namespace)
}

func (m *IstioRouteManager) Cleanup(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) error {
	k8sNS := destinationK8sNamespace(ob.Name)

	m.Logger.Info().
		Str("openbao_namespace", ob.Name).
		Str("k8s_namespace", k8sNS).
		Str("virtual_service", virtualServiceName(ob.Name)).
		Str("gateway", gatewayName(ob.Name)).
		Str("istio_paas", istioPaaSName(ob.Name)).
		Str("ip_address_pool", ipAddressPoolName(ob.Name)).
		Msg("Istio routing cleanup started")

	if err := m.deleteIfExists(ctx, virtualServiceGVR, k8sNS, virtualServiceName(ob.Name), "VirtualService"); err != nil {
		m.Logger.Error().Err(err).Str("namespace", k8sNS).Msg("VirtualService delete failed")
		return err
	}
	if err := m.deleteIfExists(ctx, gatewayGVR, k8sNS, gatewayName(ob.Name), "Gateway"); err != nil {
		m.Logger.Error().Err(err).Str("namespace", k8sNS).Msg("Gateway delete failed")
		return err
	}
	if err := m.deleteIfExists(ctx, istioPaaSGVR, k8sNS, istioPaaSName(ob.Name), "IstioPaaS"); err != nil {
		m.Logger.Error().Err(err).Str("namespace", k8sNS).Msg("IstioPaaS delete failed")
		return err
	}
	if err := m.deleteIfExists(ctx, ipAddressPoolGVR, metallbSystemNamespace, ipAddressPoolName(ob.Name), "IPAddressPool"); err != nil {
		m.Logger.Error().Err(err).Str("namespace", metallbSystemNamespace).Msg("IPAddressPool delete failed")
		return err
	}

	m.Logger.Info().Str("openbao_namespace", ob.Name).Msg("Istio routing cleanup finished")
	return nil
}

func (m *IstioRouteManager) createOrUpdate(
	ctx context.Context,
	gvr schema.GroupVersionResource,
	namespace string,
	name string,
	desired *unstructured.Unstructured,
	kind string,
) error {
	resource := m.Dync.Resource(gvr).Namespace(namespace)
	current, err := resource.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if !k8serrors.IsNotFound(err) {
			return err
		}
		m.Logger.Info().
			Str("api_version", gvr.GroupVersion().String()).
			Str("namespace", namespace).
			Str("name", name).
			Msgf("%s not found; creating", kind)
		_, err = resource.Create(ctx, desired, metav1.CreateOptions{})
		if err != nil {
			return err
		}
		m.Logger.Info().
			Str("namespace", namespace).
			Str("name", name).
			Msgf("%s created", kind)
		return nil
	}

	m.Logger.Info().
		Str("namespace", namespace).
		Str("name", name).
		Str("resource_version", current.GetResourceVersion()).
		Msgf("%s exists; updating", kind)

	desired.SetResourceVersion(current.GetResourceVersion())
	_, err = resource.Update(ctx, desired, metav1.UpdateOptions{})
	if err != nil {
		return err
	}
	m.Logger.Info().
		Str("namespace", namespace).
		Str("name", name).
		Msgf("%s updated", kind)
	return nil
}

func (m *IstioRouteManager) deleteIfExists(
	ctx context.Context,
	gvr schema.GroupVersionResource,
	namespace, name string,
	kind string,
) error {
	m.Logger.Info().
		Str("namespace", namespace).
		Str("name", name).
		Msgf("deleting %s if present", kind)

	err := m.Dync.Resource(gvr).Namespace(namespace).Delete(ctx, name, metav1.DeleteOptions{})
	if k8serrors.IsNotFound(err) {
		m.Logger.Info().
			Str("namespace", namespace).
			Str("name", name).
			Msgf("%s not present (nothing to delete)", kind)
		return nil
	}
	if err != nil {
		return err
	}
	m.Logger.Info().
		Str("namespace", namespace).
		Str("name", name).
		Msgf("%s deleted", kind)
	return nil
}

// DestinationK8sNamespace is the destination-cluster Kubernetes namespace for
// IstioPaaS / Gateway / VS and the mirrored catalyst token Secret: vaultx-<cr-name>.
func DestinationK8sNamespace(obName string) string {
	return "vaultx-" + sanitizeName(obName)
}

// destinationK8sNamespace is kept as an unexported alias for call sites in this package.
func destinationK8sNamespace(obName string) string {
	return DestinationK8sNamespace(obName)
}

func (m *IstioRouteManager) ensureNamespace(ctx context.Context, namespace string) error {
	namespaceGVR := schema.GroupVersionResource{
		Group:    "",
		Version:  "v1",
		Resource: "namespaces",
	}

	_, err := m.Dync.Resource(namespaceGVR).Get(ctx, namespace, metav1.GetOptions{})
	if err == nil {
		m.Logger.Info().Str("namespace", namespace).Msg("Destination Kubernetes namespace already exists")
		return nil
	}
	if !k8serrors.IsNotFound(err) {
		return err
	}

	m.Logger.Info().Str("namespace", namespace).Msg("Destination Kubernetes namespace not found; creating")

	obj := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "Namespace",
			"metadata": map[string]interface{}{
				"name": namespace,
			},
		},
	}
	_, err = m.Dync.Resource(namespaceGVR).Create(ctx, obj, metav1.CreateOptions{})
	if err != nil {
		return err
	}
	m.Logger.Info().Str("namespace", namespace).Msg("Destination Kubernetes namespace created")
	return nil
}

// reconcileIPAddressPool creates or updates a MetalLB IPAddressPool for spec.externalIP/32.
// When externalIP is empty the reconciler calls Cleanup instead of Reconcile (pool delete is in Cleanup).
func (m *IstioRouteManager) reconcileIPAddressPool(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) error {
	pool := m.buildIPAddressPool(ob)
	return m.createOrUpdate(ctx, ipAddressPoolGVR, metallbSystemNamespace, pool.GetName(), pool, "IPAddressPool")
}

func (m *IstioRouteManager) buildIPAddressPool(ob *v1alpha1.OpenBaoNamespace) *unstructured.Unstructured {
	ip := strings.TrimSpace(ob.Spec.ExternalIP)
	addr := fmt.Sprintf("%s/32", ip)

	obj := map[string]interface{}{
		"apiVersion": "metallb.io/v1beta1",
		"kind":       "IPAddressPool",
		"metadata": map[string]interface{}{
			"name":      ipAddressPoolName(ob.Name),
			"namespace": metallbSystemNamespace,
		},
		"spec": map[string]interface{}{
			"addresses": []interface{}{addr},
			"autoAssign":       false,
			"avoidBuggyIPs":    false,
		},
	}
	return &unstructured.Unstructured{Object: obj}
}

func (m *IstioRouteManager) buildIstioPaaS(ob *v1alpha1.OpenBaoNamespace) *unstructured.Unstructured {
	host := m.hostnameForOB(ob)

	spec := map[string]interface{}{
		"externalIP":   ob.Spec.ExternalIP,
		"hostName":     host,
		"istioVersion": m.IstioPaaSVersion,
	}
	// Omit empty publicIP so istio-automation creates a private-zone DNS record
	// (hostName + externalIP only). When publicIP is set, a public-zone record is created.
	if pub := strings.TrimSpace(ob.Spec.PublicIP); pub != "" {
		spec["publicIP"] = pub
	}

	obj := map[string]interface{}{
		"apiVersion": "paas.example.com/v1alpha1",
		"kind":       "IstioPaaS",
		"metadata": map[string]interface{}{
			"name":      istioPaaSName(ob.Name),
			"namespace": destinationK8sNamespace(ob.Name),
		},
		"spec": spec,
	}
	return &unstructured.Unstructured{Object: obj}
}

func (m *IstioRouteManager) buildGateway(ob *v1alpha1.OpenBaoNamespace) *unstructured.Unstructured {
	host := m.hostnameForOB(ob)
	labelValue := selectorValue(ob.Name, m.SelectorLabelPrefix)

	obj := map[string]interface{}{
		"apiVersion": "networking.istio.io/v1",
		"kind":       "Gateway",
		"metadata": map[string]interface{}{
			"name":      gatewayName(ob.Name),
			"namespace": destinationK8sNamespace(ob.Name),
		},
		"spec": map[string]interface{}{
			"selector": map[string]interface{}{
				m.SelectorLabelKey: labelValue,
			},
			"servers": []interface{}{
				map[string]interface{}{
					"hosts": []interface{}{host},
					"port": map[string]interface{}{
						"name":     "http-openbao",
						"number":   int64(8200),
						"protocol": "HTTP",
					},
					"tls": map[string]interface{}{
						"httpsRedirect": true,
					},
				},
				map[string]interface{}{
					"hosts": []interface{}{host},
					"port": map[string]interface{}{
						"name":     "https-openbao",
						"number":   int64(443),
						"protocol": "HTTPS",
					},
					"tls": map[string]interface{}{
						"credentialName": m.TLSCredentialName,
						"mode":           "SIMPLE",
					},
				},
			},
		},
	}
	return &unstructured.Unstructured{Object: obj}
}

func (m *IstioRouteManager) buildVirtualService(ob *v1alpha1.OpenBaoNamespace) *unstructured.Unstructured {
	host := m.hostnameForOB(ob)
	destination := fmt.Sprintf("%s.%s.svc.cluster.local", m.OpenBaoServiceName, m.OpenBaoServiceNamespace)

	obj := map[string]interface{}{
		"apiVersion": "networking.istio.io/v1",
		"kind":       "VirtualService",
		"metadata": map[string]interface{}{
			"name":      virtualServiceName(ob.Name),
			"namespace": destinationK8sNamespace(ob.Name),
		},
		"spec": map[string]interface{}{
			"gateways": []interface{}{gatewayName(ob.Name)},
			"hosts":    []interface{}{host},
			"http": []interface{}{
				map[string]interface{}{
					"match": []interface{}{
						map[string]interface{}{
							"uri": map[string]interface{}{
								"prefix": "/",
							},
						},
					},
					"route": []interface{}{
						map[string]interface{}{
							"destination": map[string]interface{}{
								"host": destination,
								"port": map[string]interface{}{
									"number": m.OpenBaoServicePort,
								},
							},
						},
					},
				},
			},
		},
	}
	return &unstructured.Unstructured{Object: obj}
}

func istioPaaSName(obName string) string {
	return "vaultx-" + sanitizeName(obName)
}

func ipAddressPoolName(obName string) string {
	return "openbao-" + sanitizeName(obName)
}

func gatewayName(obName string) string {
	return "openbao-" + sanitizeName(obName) + "-gateway"
}

func virtualServiceName(obName string) string {
	return "openbao-vs-" + sanitizeName(obName)
}

// hostnameForOB is vaultx-<cr-name>-<uid5>-<cluster>.<hostSuffix> (uid5 = first 5 hex chars of metadata.uid).
func (m *IstioRouteManager) hostnameForOB(ob *v1alpha1.OpenBaoNamespace) string {
	return HostnameForOB(ob, m.ClusterName, m.HostSuffix)
}

func uidHash5(ob *v1alpha1.OpenBaoNamespace) string {
	raw := strings.ToLower(strings.ReplaceAll(string(ob.UID), "-", ""))
	if len(raw) >= 5 {
		return raw[:5]
	}
	name := sanitizeName(ob.Name)
	if len(name) >= 5 {
		return name[:5]
	}
	return name
}

// HostnameForOB is the per-tenant ingress FQDN: vaultx-<cr-name>-<uid5>-<cluster>.<hostSuffix>.
func HostnameForOB(ob *v1alpha1.OpenBaoNamespace, clusterName, hostSuffix string) string {
	return fmt.Sprintf(
		"vaultx-%s-%s-%s.%s",
		sanitizeName(ob.Name),
		uidHash5(ob),
		sanitizeName(clusterName),
		strings.TrimPrefix(strings.TrimSpace(hostSuffix), "."),
	)
}

// OpenBaoUIBaseURL is the HTTPS origin for a per-tenant unique-ingress host.
func OpenBaoUIBaseURL(ob *v1alpha1.OpenBaoNamespace, clusterName, hostSuffix string) string {
	return "https://" + HostnameForOB(ob, clusterName, hostSuffix)
}

// OpenBaoUIURL is the OpenBao UI login URL for status when unique ingress is active with externalIP.
func OpenBaoUIURL(ob *v1alpha1.OpenBaoNamespace, clusterName, hostSuffix string) string {
	return fmt.Sprintf("%s/ui/vault/auth?namespace=%s&with=oidc", OpenBaoUIBaseURL(ob, clusterName, hostSuffix), ob.Name)
}

func selectorValue(obName, prefix string) string {
	return fmt.Sprintf("%s-%s", strings.TrimSuffix(prefix, "-"), sanitizeName(obName))
}

func sanitizeName(in string) string {
	return strings.ToLower(strings.TrimSpace(in))
}
