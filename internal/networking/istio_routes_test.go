package networking

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"

	v1alpha1 "openbao-project/pkg/apis/openbao-project/v1alpha1"
)

// TestBuildGateway_UsesExpectedSelector checks Gateway naming, namespace (tenant K8s ns),
// Istio workload selector (istio-ingressgateway: vaultx-<name>), HTTP+HTTPS servers on tenant host.
func TestBuildGateway_UsesExpectedSelector(t *testing.T) {
	manager := &IstioRouteManager{
		TLSCredentialName:   "star-cloudservices-cert",
		HostSuffix:          "cloudservices.example.com",
		ClusterName:         "punesp1",
		SelectorLabelKey:    "istio-ingressgateway",
		SelectorLabelPrefix: "vaultx",
	}

	ob := &v1alpha1.OpenBaoNamespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: "shashank",
			UID:  "2ebd4cb4-7e5f-46eb-9435-8e4a21f2a055",
		},
	}

	gw := manager.buildGateway(ob)
	selector, found, err := unstructured.NestedMap(gw.Object, "spec", "selector")
	assert.NoError(t, err)
	assert.True(t, found)

	servers, found, err := unstructured.NestedSlice(gw.Object, "spec", "servers")
	assert.NoError(t, err)
	assert.True(t, found)
	assert.NotEmpty(t, servers)

	assert.Len(t, servers, 2)

	wantHost := "vaultx-shashank-2ebd4-punesp1.cloudservices.example.com"

	httpServer, ok := servers[0].(map[string]interface{})
	assert.True(t, ok)
	httpHosts, found, err := unstructured.NestedStringSlice(httpServer, "hosts")
	assert.NoError(t, err)
	assert.True(t, found)
	httpPort, found, err := unstructured.NestedMap(httpServer, "port")
	assert.NoError(t, err)
	assert.True(t, found)
	httpTLS, found, err := unstructured.NestedMap(httpServer, "tls")
	assert.NoError(t, err)
	assert.True(t, found)

	httpsServer, ok := servers[1].(map[string]interface{})
	assert.True(t, ok)
	httpsHosts, found, err := unstructured.NestedStringSlice(httpsServer, "hosts")
	assert.NoError(t, err)
	assert.True(t, found)
	httpsPort, found, err := unstructured.NestedMap(httpsServer, "port")
	assert.NoError(t, err)
	assert.True(t, found)
	httpsTLS, found, err := unstructured.NestedMap(httpsServer, "tls")
	assert.NoError(t, err)
	assert.True(t, found)

	assert.Equal(t, "vaultx-shashank", selector["istio-ingressgateway"])
	assert.Equal(t, "openbao-shashank-gateway", gw.GetName())
	assert.Equal(t, "vaultx-shashank", gw.GetNamespace())
	assert.Equal(t, []string{wantHost}, httpHosts)
	assert.Equal(t, "http-openbao", httpPort["name"])
	assert.Equal(t, int64(8200), httpPort["number"])
	assert.Equal(t, "HTTP", httpPort["protocol"])
	assert.Equal(t, true, httpTLS["httpsRedirect"])
	assert.Equal(t, []string{wantHost}, httpsHosts)
	assert.Equal(t, "https-openbao", httpsPort["name"])
	assert.Equal(t, int64(443), httpsPort["number"])
	assert.Equal(t, "HTTPS", httpsPort["protocol"])
	assert.Equal(t, "star-cloudservices-cert", httpsTLS["credentialName"])
	assert.Equal(t, "SIMPLE", httpsTLS["mode"])
}

// TestBuildVirtualService_UsesExpectedGatewayAndDestination checks VirtualService references the per-tenant Gateway,
// lives in the tenant namespace, and routes to the shared OpenBao Service DNS name.
func TestBuildVirtualService_UsesExpectedGatewayAndDestination(t *testing.T) {
	manager := &IstioRouteManager{
		HostSuffix:              "cloudservices.example.com",
		ClusterName:             "punesp1",
		OpenBaoServiceName:      "openbao-active",
		OpenBaoServiceNamespace: "vks-openbao",
		OpenBaoServicePort:      8200,
	}
	ob := &v1alpha1.OpenBaoNamespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: "shashank",
			UID:  "2ebd4cb4-7e5f-46eb-9435-8e4a21f2a055",
		},
	}

	vs := manager.buildVirtualService(ob)
	gateways, found, err := unstructured.NestedStringSlice(vs.Object, "spec", "gateways")
	assert.NoError(t, err)
	assert.True(t, found)

	httpRoutes, found, err := unstructured.NestedSlice(vs.Object, "spec", "http")
	assert.NoError(t, err)
	assert.True(t, found)
	assert.NotEmpty(t, httpRoutes)

	firstHTTPRoute, ok := httpRoutes[0].(map[string]interface{})
	assert.True(t, ok)
	routeEntries, found, err := unstructured.NestedSlice(firstHTTPRoute, "route")
	assert.NoError(t, err)
	assert.True(t, found)
	assert.NotEmpty(t, routeEntries)

	firstDestinationRoute, ok := routeEntries[0].(map[string]interface{})
	assert.True(t, ok)
	destination, found, err := unstructured.NestedMap(firstDestinationRoute, "destination")
	assert.NoError(t, err)
	assert.True(t, found)

	assert.Equal(t, "openbao-vs-shashank", vs.GetName())
	assert.Equal(t, "vaultx-shashank", vs.GetNamespace())
	assert.Equal(t, []string{"openbao-shashank-gateway"}, gateways)
	assert.Equal(t, "openbao-active.vks-openbao.svc.cluster.local", destination["host"])
}

// TestSelectorValue ensures gateway selector label value is vaultx-<cr-name> whether prefix is "vaultx" or "vaultx-".
func TestSelectorValue(t *testing.T) {
	assert.Equal(t, "vaultx-shashank", selectorValue("shashank", "vaultx"))
	assert.Equal(t, "vaultx-shashank", selectorValue("shashank", "vaultx-"))
}

func TestIstioPaaSName(t *testing.T) {
	assert.Equal(t, "vaultx-kohli", istioPaaSName("kohli"))
}

func TestReconcile_RequiresIstioVersion(t *testing.T) {
	m := &IstioRouteManager{
		Logger:           zerolog.Nop(),
		Dync:             testIstioRoutingDynamicClient(),
		HostSuffix:       "cloudservices.example.com",
		ClusterName:      "punesp1",
		IstioPaaSVersion: "",
	}
	ob := &v1alpha1.OpenBaoNamespace{}
	ob.Name = "shashank"
	ob.Spec.ExternalIP = "10.0.0.1"

	_, err := m.Reconcile(context.Background(), ob)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ISTIO_VERSION")
}

func TestHostnameForOB(t *testing.T) {
	ob := &v1alpha1.OpenBaoNamespace{
		ObjectMeta: metav1.ObjectMeta{Name: "shashank", UID: "2ebd4cb4-7e5f-46eb-9435-8e4a21f2a055"},
	}
	assert.Equal(t, "vaultx-shashank-2ebd4-punesp1.cloudservices.example.com",
		HostnameForOB(ob, "punesp1", "cloudservices.example.com"))
}

func TestOpenBaoUIURL(t *testing.T) {
	ob := &v1alpha1.OpenBaoNamespace{
		ObjectMeta: metav1.ObjectMeta{Name: "shashank", UID: "2ebd4cb4-7e5f-46eb-9435-8e4a21f2a055"},
	}
	assert.Equal(t,
		"https://vaultx-shashank-2ebd4-punesp1.cloudservices.example.com/ui/vault/auth?namespace=shashank&with=oidc",
		OpenBaoUIURL(ob, "punesp1", "cloudservices.example.com"),
	)
}

func TestBuildIstioPaaS_Spec(t *testing.T) {
	m := &IstioRouteManager{
		HostSuffix:       "cloudservices.example.com",
		ClusterName:      "punesp1",
		IstioPaaSVersion: "1.26.2",
	}
	ob := &v1alpha1.OpenBaoNamespace{
		ObjectMeta: metav1.ObjectMeta{Name: "kohli", UID: "a1b2c3d4-e5f6-7890-abcd-ef1234567890"},
	}
	ob.Spec.ExternalIP = "10.0.0.1"
	ob.Spec.PublicIP = "49.0.0.1"

	u := m.buildIstioPaaS(ob)
	assert.Equal(t, "vaultx-kohli", u.GetName())
	assert.Equal(t, "vaultx-kohli", u.GetNamespace())

	spec, found, err := unstructured.NestedMap(u.Object, "spec")
	assert.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, "10.0.0.1", spec["externalIP"])
	assert.Equal(t, "49.0.0.1", spec["publicIP"])
	assert.Equal(t, "vaultx-kohli-a1b2c-punesp1.cloudservices.example.com", spec["hostName"])
	assert.Equal(t, "1.26.2", spec["istioVersion"])
}

func TestBuildIstioPaaS_OmitsEmptyPublicIP(t *testing.T) {
	m := &IstioRouteManager{
		HostSuffix:       "cloudservices.example.com",
		ClusterName:      "punesp1",
		IstioPaaSVersion: "1.26.2",
	}
	ob := &v1alpha1.OpenBaoNamespace{
		ObjectMeta: metav1.ObjectMeta{Name: "kohli", UID: "a1b2c3d4-e5f6-7890-abcd-ef1234567890"},
	}
	ob.Spec.ExternalIP = "10.0.0.1"

	u := m.buildIstioPaaS(ob)
	spec, found, err := unstructured.NestedMap(u.Object, "spec")
	assert.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, "10.0.0.1", spec["externalIP"])
	_, hasPublicIP := spec["publicIP"]
	assert.False(t, hasPublicIP)
	assert.Equal(t, "vaultx-kohli-a1b2c-punesp1.cloudservices.example.com", spec["hostName"])
}

func TestIPAddressPoolName(t *testing.T) {
	assert.Equal(t, "openbao-kohli", ipAddressPoolName("kohli"))
}

func TestBuildIPAddressPool_Spec(t *testing.T) {
	m := &IstioRouteManager{}
	ob := &v1alpha1.OpenBaoNamespace{}
	ob.Name = "kohli"
	ob.Spec.ExternalIP = "100.88.146.55"

	u := m.buildIPAddressPool(ob)
	assert.Equal(t, "openbao-kohli", u.GetName())
	assert.Equal(t, "metallb-system", u.GetNamespace())

	spec, found, err := unstructured.NestedMap(u.Object, "spec")
	assert.NoError(t, err)
	assert.True(t, found)
	addrs, ok := spec["addresses"].([]interface{})
	assert.True(t, ok)
	assert.Len(t, addrs, 1)
	assert.Equal(t, "100.88.146.55/32", addrs[0])
	assert.Equal(t, false, spec["autoAssign"])
	assert.Equal(t, false, spec["avoidBuggyIPs"])
}

// CASE 1: empty externalIP/publicIP → central ingress. Production calls Cleanup, not buildIstioPaaS/Reconcile.
func TestEmptyExternalIPAndPublicIP_CentralIngress(t *testing.T) {
	const hostSuffix = "cloudservices.example.com"
	ob := &v1alpha1.OpenBaoNamespace{
		ObjectMeta: metav1.ObjectMeta{Name: "shashank", UID: "2ebd4cb4-7e5f-46eb-9435-8e4a21f2a055"},
	}

	assert.True(t, UsesCentralIngressForCR(ob))
	assert.Equal(t,
		"https://openbao.central.example.com/ui/vault/auth?namespace=shashank&with=oidc",
		ResolveStatusURL("https://openbao.central.example.com", hostSuffix, "punesp1", ob, IstioRoutingResult{}, nil),
	)
	assert.Equal(t, "100.107.12.150", ResolveStatusIngressVIP("100.107.12.150", ob))
}

// TestCleanup_EmptyExternalIP documents CASE 1: reconciler calls Cleanup (not Reconcile) when externalIP is empty.
func TestCleanup_EmptyExternalIP(t *testing.T) {
	const hostSuffix = "cloudservices.example.com"
	ctx := context.Background()

	t.Run("testcase1_create_empty_IPs", func(t *testing.T) {
		ob := &v1alpha1.OpenBaoNamespace{}
		ob.Name = "shashank"

		logger, logBuf := testIstioRoutingLogger()
		m := &IstioRouteManager{
			Logger:           logger,
			Dync:             testIstioRoutingDynamicClient(),
			HostSuffix:       hostSuffix,
			IstioPaaSVersion: "1.26.2",
		}

		require.NoError(t, m.Cleanup(ctx, ob))
		assertLogMessages(t, logBuf,
			"deleting VirtualService if present",
			"deleting Gateway if present",
			"deleting IstioPaaS if present",
			"deleting IPAddressPool if present",
		)
		_, err := m.Dync.Resource(ipAddressPoolGVR).Namespace(metallbSystemNamespace).
			Get(ctx, ipAddressPoolName(ob.Name), metav1.GetOptions{})
		assert.True(t, k8serrors.IsNotFound(err))
	})

	t.Run("testcase2_update_clears_IPs", func(t *testing.T) {
		ob := &v1alpha1.OpenBaoNamespace{}
		ob.Name = "shashank"

		dc := testIstioRoutingDynamicClient(
			testUnstructuredIPAddressPool("openbao-shashank", "10.0.0.1/32"),
		)
		existingIstioPaaS := testUnstructuredIstioPaaS("shashank", "10.0.0.1", "49.0.0.1", hostSuffix)
		existingIstioPaaS.SetNamespace(destinationK8sNamespace(ob.Name))
		_, createErr := dc.Resource(istioPaaSGVR).Namespace(destinationK8sNamespace(ob.Name)).Create(ctx, existingIstioPaaS, metav1.CreateOptions{})
		require.NoError(t, createErr)

		logger, logBuf := testIstioRoutingLogger()
		m := &IstioRouteManager{
			Logger:           logger,
			Dync:             dc,
			HostSuffix:       hostSuffix,
			IstioPaaSVersion: "1.26.2",
		}

		require.NoError(t, m.Cleanup(ctx, ob))
		assertLogMessages(t, logBuf, "IPAddressPool deleted", "IstioPaaS deleted")
		_, err := m.Dync.Resource(ipAddressPoolGVR).Namespace(metallbSystemNamespace).
			Get(ctx, ipAddressPoolName(ob.Name), metav1.GetOptions{})
		assert.True(t, k8serrors.IsNotFound(err))
		_, err = m.Dync.Resource(istioPaaSGVR).Namespace(destinationK8sNamespace(ob.Name)).Get(ctx, istioPaaSName(ob.Name), metav1.GetOptions{})
		assert.True(t, k8serrors.IsNotFound(err))
	})
}

func testIstioRoutingLogger() (zerolog.Logger, *strings.Builder) {
	var buf strings.Builder
	return zerolog.New(&buf).Level(zerolog.InfoLevel), &buf
}

func zerologMessages(buf *strings.Builder) []string {
	var msgs []string
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var entry map[string]interface{}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		if m, ok := entry["message"].(string); ok {
			msgs = append(msgs, m)
		}
	}
	return msgs
}

func assertLogMessages(t *testing.T, buf *strings.Builder, want ...string) {
	t.Helper()
	msgs := zerologMessages(buf)
	for _, w := range want {
		found := false
		for _, m := range msgs {
			if m == w {
				found = true
				break
			}
		}
		assert.True(t, found, "expected log message %q; got %v", w, msgs)
	}
}

func testIstioRoutingDynamicClient(objects ...runtime.Object) *dynamicfake.FakeDynamicClient {
	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		ipAddressPoolGVR: "IPAddressPoolList",
		istioPaaSGVR:     "IstioPaaSList",
	}
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, objects...)
}

func testUnstructuredIPAddressPool(name, address string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "metallb.io/v1beta1",
		"kind":       "IPAddressPool",
		"metadata": map[string]interface{}{
			"name":      name,
			"namespace": metallbSystemNamespace,
		},
		"spec": map[string]interface{}{
			"addresses": []interface{}{address},
		},
	}}
}

func testUnstructuredIstioPaaS(namespace, externalIP, publicIP, hostSuffix string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "paas.example.com/v1alpha1",
		"kind":       "IstioPaaS",
		"metadata": map[string]interface{}{
			"name":      istioPaaSName(namespace),
			"namespace": namespace,
		},
		"spec": map[string]interface{}{
			"externalIP":   externalIP,
			"publicIP":     publicIP,
			"hostName": HostnameForOB(&v1alpha1.OpenBaoNamespace{
				ObjectMeta: metav1.ObjectMeta{Name: namespace, UID: "2ebd4cb4-7e5f-46eb-9435-8e4a21f2a055"},
			}, "punesp1", hostSuffix),
			"istioVersion": "1.26.2",
		},
	}}
}
