package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// +genclient
// +kubebuilder:resource:scope=Namespaced
// +kubebuilder:resource:shortName=opns
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=".metadata.creationTimestamp"
// +kubebuilder:printcolumn:name="URL",type=string,JSONPath=".status.url"
// +kubebuilder:printcolumn:name="Status",type=string,JSONPath=".status.status"
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=".status.reason",priority=1
type OpenBaoNamespace struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              OpenBaoNamespaceSpec   `json:"spec,omitempty"`
	Status            OpenBaoNamespaceStatus `json:"status,omitempty"`
}

type OpenBaoNamespaceSpec struct {
	ExternalIP  string       `json:"externalIP,omitempty"`
	PublicIP    string       `json:"publicIP,omitempty"`
	Memberships []Membership `json:"memberships,omitempty"`
}

type Membership struct {
	Name    string   `json:"name,omitempty"`
	// +kubebuilder:validation:Enum="user";"group"
	// +kubebuilder:default:="user"
	Type    string   `json:"type,omitempty"` 
	Engines []Engine `json:"engines,omitempty"`
}

type Engine struct {
	// +kubebuilder:validation:Enum=kv;transit
	Type  string       `json:"type,omitempty"`
	Paths []Path       `json:"paths,omitempty"` // kv engine mount paths
	Keys  []TransitKey `json:"keys,omitempty"`  // transit engine encryption keys
}

type Path struct {
	Name string `json:"name"`
	// Verbs apply to kv engine paths only. Defaults to full CRUD+list when omitted.
	Verbs []string `json:"verbs,omitempty"`
}

// TransitKey declares a transit engine encryption key and optional creation-time config.
type TransitKey struct {
	Name      string     `json:"name"`
	KeyConfig *KeyConfig `json:"keyConfig,omitempty"`
}

// KeyConfig holds transit key settings managed by the controller.
// KeyType, Derived, and ConvergentEncryption apply only at key creation (immutable in OpenBao).
// Exportable, DeletionAllowed, AutoRotationPeriod, MinEncryptionVersion, and MinDecryptionVersion are
// reconciled on existing keys via POST /transit/keys/:name/config (operator credentials).
type KeyConfig struct {
	// KeyType is the cryptographic algorithm for the key.
	KeyType string `json:"keyType,omitempty"`
	Derived bool `json:"derived,omitempty"`
	// ConvergentEncryption enables deterministic encryption (same plaintext → same
	// ciphertext). Requires Derived to be true.
	ConvergentEncryption bool `json:"convergentEncryption,omitempty"`
	// Exportable enables key export in OpenBao. One-way: cannot be set back to false.
	Exportable *bool `json:"exportable,omitempty"`
	// DeletionAllowed maps to OpenBao deletion_allowed (portal "Allow deletion").
	// Defaults to false when omitted. Catalyst/portal should send true when hard-delete is intended.
	// Customers cannot hard-delete via API; to delete, onboard/update the key in the CR with deletionAllowed: true
	// +kubebuilder:default=false
	DeletionAllowed *bool `json:"deletionAllowed,omitempty"`
	// AutoRotationPeriod is an OpenBao duration string (e.g. "24h"). Use "0" to disable.
	AutoRotationPeriod string `json:"autoRotationPeriod,omitempty"`
	// MinEncryptionVersion is the minimum key version used for encrypt/sign/HMAC.
	MinEncryptionVersion *int `json:"minEncryptionVersion,omitempty"`
	// MinDecryptionVersion is the minimum key version accepted for decrypt/verify.
	MinDecryptionVersion *int `json:"minDecryptionVersion,omitempty"`
}

type OpenBaoNamespaceStatus struct {
	// Example: Success / Failed / InProgress
	Status string `json:"status,omitempty"`

	// Top-level failure reason for namespace-level operations (Steps 1, D, E, F, G).
	// Not set for membership-level failures — see status.memberships[].reason for those.
	Reason string `json:"reason,omitempty"`

	// UI URL for OpenBao login for this namespace
	URL string `json:"url,omitempty"`

	// CustomAPIsURL is the public base URL for vaultx-api (DomainMapping host).
	CustomAPIsURL string `json:"customAPIsURL,omitempty"`

	// TenantNamespace is the destination K8s namespace vaultx-<opns> (IstioPaaS / tcx Secret).
	TenantNamespace string `json:"tenantNamespace,omitempty"`

	// CatalystTokenSecretName is vaultx-tcx-token-<opns> on the destination tenant namespace
	// (source/minit still uses legacy tcx-vaultx-catalyst-token-<opns>).
	CatalystTokenSecretName string `json:"catalystTokenSecretName,omitempty"`

	// TokenMetadataConfigMapName is vaultx-<opns>-tokens in the destination tenant namespace
	// (vaultx-api token accessor/policy ConfigMap).
	TokenMetadataConfigMapName string `json:"tokenMetadataConfigMapName,omitempty"`

	// The VIP exposed for OpenBao
	IngressVIP string `json:"ingressVIP,omitempty"`

	// Timestamp of last successful or attempted apply
	LastApplyTime *metav1.Time `json:"lastApplyTime,omitempty"`

	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Per-membership status summary
	Memberships []MembershipStatus `json:"memberships,omitempty"`
}

// Individual membership status
type MembershipStatus struct {
	Name   string `json:"name,omitempty"`
	Status string `json:"status,omitempty"` // Success / Failed
	Reason string `json:"reason,omitempty"`
	OIDCRoleName string `json:"oidcRoleName,omitempty"`
}

// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
type OpenBaoNamespaceList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []OpenBaoNamespace `json:"items"`
}