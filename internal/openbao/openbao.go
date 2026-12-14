package openbao

import (
	"context"

	"github.com/hashicorp/vault/api"
)

const (
	// TransitMetadataKVMount stores controller-provisioned transit key metadata.
	TransitMetadataKVMount = "transit-metadata"
	// TransitProvisionedSecret is the KV secret path under TransitMetadataKVMount.
	TransitProvisionedSecret = "tcx-provisioned"
	// TransitKeyCreatedTimeSuffix is appended to a transit key name in the metadata ledger.
	TransitKeyCreatedTimeSuffix = "CreatedTime"
)

// TransitKeyCreatedTimeLedgerField returns the KV field name for controller-provisioned key creation time.
func TransitKeyCreatedTimeLedgerField(keyName string) string {
	return keyName + TransitKeyCreatedTimeSuffix
}

// OpenBaoVault is the subset of Vault/OpenBao operations the controller needs.
// Implemented by controller wiring; tests use fakes in the controller package.
type OpenBaoVault interface {
	CreateNamespace(ctx context.Context, name string) error
	DeleteNamespace(ctx context.Context, name string) error
	CleanupOIDCRoles(ctx context.Context, namespace string)
	CleanupPolicies(ctx context.Context, namespace string)
	ListKVMountPaths(ctx context.Context) (map[string]struct{}, error)
	Unmount(ctx context.Context, engine string) error
	EnableKVEngine(ctx context.Context, namespace, pathname string) error
	EnableTransitEngine(ctx context.Context, namespace string) error
	CreateTransitKey(ctx context.Context, namespace, keyName string, opts TransitKeyCreateOptions) error
	UpdateTransitKeyConfig(ctx context.Context, namespace, keyName string, opts TransitKeyConfigOptions) error
	ReadTransitKey(ctx context.Context, namespace, keyName string) (TransitKeyState, error)
	DeleteTransitKey(ctx context.Context, namespace, keyName string) error
	// GetProvisionedTransitKeyNames returns key names tracked in tcx-provisioned (<key>CreatedTime).
	GetProvisionedTransitKeyNames(ctx context.Context, namespace string) (map[string]struct{}, error)
	SetTransitKeyCreatedTimeLedger(ctx context.Context, namespace, keyName string) error
	RemoveProvisionedTransitKey(ctx context.Context, namespace, keyName string) error
	PutPolicy(ctx context.Context, namespace, policyName, policy string) error
	// CreateOrphanPeriodicToken creates an orphan periodic token bound to policies in the OpenBao namespace.
	CreateOrphanPeriodicToken(ctx context.Context, namespace string, policies []string, period, displayName string) (token string, err error)
	// RevokeOrphanToken revokes an orphan token (best-effort cleanup).
	RevokeOrphanToken(ctx context.Context, namespace, token string) error
	EnableOIDC(ctx context.Context, namespace string) error
	ConfigureOIDC(ctx context.Context, namespace, user string) error
	CreateOIDCRole(ctx context.Context, namespace, user string, baseURL string) error
}

// TransitKeyState reports whether a transit key exists and its current config metadata.
type TransitKeyState struct {
	Exists           bool
	LatestVersion    int
	DeletionAllowed  bool
}

// TransitKeyCreateOptions holds creation-time parameters applied when the controller creates a new key.
type TransitKeyCreateOptions struct {
	KeyType              string
	Derived              bool
	ConvergentEncryption bool
}

// TransitKeyConfigOptions holds tunable key settings applied via POST /transit/keys/:name/config.
// Exportable, DeletionAllowed, AutoRotationPeriod, MinEncryptionVersion, and MinDecryptionVersion are
// reconciled on existing keys via POST /transit/keys/:name/config (operator credentials).
type TransitKeyConfigOptions struct {
	Exportable           *bool
	DeletionAllowed      *bool
	AutoRotationPeriod   string
	MinEncryptionVersion *int
	MinDecryptionVersion *int
}

type OpenBaoClient struct {
	Client *api.Client
}

func NewOpenBaoClient(baseURL, token string) (*OpenBaoClient, error) {
	cfg := api.DefaultConfig()
	cfg.Address = baseURL

	tls := &api.TLSConfig{
		Insecure: true,
	}
	if err := cfg.ConfigureTLS(tls); err != nil {
		return nil, err
	}

	client, err := api.NewClient(cfg)
	if err != nil {
		return nil, err
	}

	client.SetToken(token)

	return &OpenBaoClient{Client: client}, nil
}
