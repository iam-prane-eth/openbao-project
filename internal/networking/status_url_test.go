package networking

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	v1alpha1 "openbao-project/pkg/apis/openbao-project/v1alpha1"
)

const (
	testCentralURL     = "https://openbao.central.example.com"
	testHostSuffix     = "cloudservices.example.com"
	testClusterName    = "punesp1"
	testOBUID          = "2ebd4cb4-7e5f-46eb-9435-8e4a21f2a055"
	testTenantHostname = "vaultx-shashank-2ebd4-punesp1.cloudservices.example.com"
)

func testOB(name, externalIP, publicIP string) *v1alpha1.OpenBaoNamespace {
	return &v1alpha1.OpenBaoNamespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
			UID:  testOBUID,
		},
		Spec: v1alpha1.OpenBaoNamespaceSpec{
			ExternalIP: externalIP,
			PublicIP:   publicIP,
		},
	}
}

func testTenantUIURL(ob *v1alpha1.OpenBaoNamespace) string {
	return OpenBaoUIURL(ob, testClusterName, testHostSuffix)
}

// CASE 1: missing externalIP → central ingress (publicIP alone is ignored).
func TestResolveStatusURL_Case1_CentralIngress(t *testing.T) {
	ob := testOB("shashank", "", "")
	tenantURL := testTenantUIURL(ob)

	t.Run("empty externalIP and publicIP", func(t *testing.T) {
		got := ResolveStatusURL(testCentralURL, testHostSuffix, testClusterName, ob, IstioRoutingResult{}, nil)
		assert.Equal(t, centralUIURL(testCentralURL, "shashank"), got)
		assert.NotEqual(t, tenantURL, got)
	})

	t.Run("only publicIP set uses central", func(t *testing.T) {
		obPub := testOB("shashank", "", "49.0.0.1")
		got := ResolveStatusURL(testCentralURL, testHostSuffix, testClusterName, obPub, IstioRoutingResult{}, nil)
		assert.Equal(t, centralUIURL(testCentralURL, "shashank"), got)
	})
}

// externalIP alone → per-tenant path (private URL); empty Istio result means URL not ready yet.
func TestResolveStatusURL_ExternalIPOnly_PerTenant(t *testing.T) {
	obExt := testOB("shashank", "10.10.10.10", "")
	assert.False(t, UsesCentralIngressForCR(obExt))
	assert.Empty(t, ResolveStatusURL(testCentralURL, testHostSuffix, testClusterName, obExt, IstioRoutingResult{}, nil))

	full := IstioRoutingResult{
		NamespaceReady: true, IPAddressPoolReady: true, IstioPaaSReady: true,
		GatewayReady: true, VirtualServiceReady: true,
	}
	assert.Equal(t, testTenantUIURL(obExt),
		ResolveStatusURL(testCentralURL, testHostSuffix, testClusterName, obExt, full, nil))
	assert.Empty(t, ResolveStatusIngressVIP("100.107.12.150", obExt))
}

// Before Step G: empty IstioRoutingResult and nil error must not produce tenant URL.
func TestResolveStatusURL_InProgressEmptyResult(t *testing.T) {
	ob := testOB("shashank", "10.10.10.10", "49.0.0.1")
	got := ResolveStatusURL(testCentralURL, testHostSuffix, testClusterName, ob, IstioRoutingResult{}, nil)
	assert.Empty(t, got)
}

// CASE 2: both externalIP and publicIP set; full Istio success → tenant URL, no ingressVIP.
func TestResolveStatusURL_Case2_PerTenantIngressSuccess(t *testing.T) {
	ob := testOB("shashank", "10.10.10.10", "49.0.0.1")

	full := IstioRoutingResult{
		NamespaceReady:      true,
		IPAddressPoolReady:  true,
		IstioPaaSReady:      true,
		GatewayReady:        true,
		VirtualServiceReady: true,
	}

	got := ResolveStatusURL(testCentralURL, testHostSuffix, testClusterName, ob, full, nil)
	assert.Equal(t, testTenantUIURL(ob), got)
	assert.Empty(t, ResolveStatusIngressVIP("100.107.12.150", ob))
}

// Partial failure: Gateway/VS failed → no URL; pool/IstioPaaS failed but VS+GW ok → tenant URL on failure.
func TestResolveStatusURL_PartialIstioFailure(t *testing.T) {
	ob := testOB("shashank", "10.10.10.10", "49.0.0.1")
	istioErr := errors.New("istio step failed")
	wantURL := testTenantUIURL(ob)

	t.Run("Gateway failed — empty URL", func(t *testing.T) {
		res := IstioRoutingResult{
			NamespaceReady: true, IPAddressPoolReady: true, IstioPaaSReady: true,
		}
		assert.Empty(t, ResolveStatusURL(testCentralURL, testHostSuffix, testClusterName, ob, res, istioErr))
	})

	t.Run("VirtualService failed — empty URL", func(t *testing.T) {
		res := IstioRoutingResult{
			NamespaceReady: true, IPAddressPoolReady: true, IstioPaaSReady: true, GatewayReady: true,
		}
		assert.Empty(t, ResolveStatusURL(testCentralURL, testHostSuffix, testClusterName, ob, res, istioErr))
	})

	t.Run("IstioPaaS failed but Gateway and VS ok — tenant URL", func(t *testing.T) {
		res := IstioRoutingResult{
			NamespaceReady: true, IPAddressPoolReady: true,
			GatewayReady: true, VirtualServiceReady: true,
		}
		assert.Equal(t, wantURL,
			ResolveStatusURL(testCentralURL, testHostSuffix, testClusterName, ob, res, istioErr))
	})

	t.Run("IPAddressPool failed but Gateway and VS ok — tenant URL", func(t *testing.T) {
		res := IstioRoutingResult{
			NamespaceReady: true, IstioPaaSReady: true,
			GatewayReady: true, VirtualServiceReady: true,
		}
		assert.Equal(t, wantURL,
			ResolveStatusURL(testCentralURL, testHostSuffix, testClusterName, ob, res, istioErr))
	})
}

func TestResolveStatusIngressVIP_CentralShowsSecret(t *testing.T) {
	ob := testOB("shashank", "", "")
	assert.Equal(t, "100.107.12.150", ResolveStatusIngressVIP("100.107.12.150", ob))
}

func TestResolveStatusIngressVIP_PerTenantEmpty(t *testing.T) {
	ob := testOB("shashank", "10.10.10.10", "49.0.0.1")
	assert.Empty(t, ResolveStatusIngressVIP("100.107.12.150", ob))
}
