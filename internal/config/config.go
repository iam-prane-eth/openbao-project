package config

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pkg/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

const defaultConfigDir = "/var/run/secrets/openbao"

type Settings struct {
	OpenBaoURL                  string
	OpenBaoToken                string
	LogLevel                    string
	IngressVIP                  string
	OpenBaoService              string
	OpenBaoServiceNamespace     string
	IstioVersion                string
	DestinationClusterName      string
	DestinationClusterNamespace string
	VaultxAPIURL                string // vaultxApiURL — public/base URL for vaultx-api (DomainMapping)
}

// Load reads configuration from a mounted secret directory (in-cluster) and/or
// environment variables / flags (local/dev). Secret file names must match the
// keys below (e.g. OPENBAO_TOKEN). Explicit env vars override mounted files.
func Load() (*Settings, error) {
	cfg := &Settings{LogLevel: "info"}

	configDir := getenvOr("OPENBAO_CONFIG_DIR", defaultConfigDir)
	values, err := readConfigDir(configDir)
	if err != nil {
		return nil, err
	}
	if err := applyValues(cfg, values); err != nil {
		return nil, err
	}
	applyEnvOverrides(cfg)

	flag.StringVar(&cfg.OpenBaoURL, "openbao-url", cfg.OpenBaoURL, "URL of the OpenBao server")
	flag.StringVar(&cfg.OpenBaoToken, "openbao-token", cfg.OpenBaoToken, "Root token for OpenBao API")
	flag.StringVar(&cfg.LogLevel, "log-level", cfg.LogLevel, "Log level (debug, info, warn, error)")
	flag.StringVar(&cfg.IngressVIP, "ingress-vip", cfg.IngressVIP, "Ingress VIP of the cluster")
	flag.Parse()

	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func getenvOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func readConfigDir(dir string) (map[string]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to read config dir %q: %w", dir, err)
	}
	values := make(map[string]string, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), "..") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("failed to read config file %q: %w", entry.Name(), err)
		}
		values[entry.Name()] = strings.TrimSpace(string(data))
	}
	return values, nil
}

func applyValues(cfg *Settings, values map[string]string) error {
	if len(values) == 0 {
		return nil
	}
	// Prefer keys already used in cluster Secrets; also accept UPPER_SNAKE names.
	set := func(dst *string, keys ...string) {
		for _, key := range keys {
			if v, ok := values[key]; ok {
				*dst = v
				return
			}
		}
	}
	set(&cfg.OpenBaoURL, "openbaoURL", "OPENBAO_URL")
	set(&cfg.OpenBaoToken, "token", "OPENBAO_TOKEN")
	set(&cfg.LogLevel, "logLevel", "LOG_LEVEL")
	set(&cfg.IngressVIP, "ingressVIP", "INGRESS_VIP")
	set(&cfg.OpenBaoService, "openbaoService", "OPENBAO_SERVICE")
	set(&cfg.OpenBaoServiceNamespace, "openbaoServiceNamespace", "OPENBAO_SERVICE_NAMESPACE")
	set(&cfg.IstioVersion, "istioVersion", "ISTIO_VERSION")
	set(&cfg.DestinationClusterName, "destClusterName", "DESTINATION_CLUSTER_NAME")
	set(&cfg.DestinationClusterNamespace, "destClusterNamespace", "DESTINATION_CLUSTER_NAMESPACE")
	set(&cfg.VaultxAPIURL, "vaultxApiURL", "VAULTX_API_URL")
	return nil
}

func applyEnvOverrides(cfg *Settings) {
	override := func(dst *string, key string) {
		if v, ok := os.LookupEnv(key); ok {
			*dst = v
		}
	}
	override(&cfg.OpenBaoURL, "OPENBAO_URL")
	override(&cfg.OpenBaoToken, "OPENBAO_TOKEN")
	override(&cfg.LogLevel, "LOG_LEVEL")
	override(&cfg.IngressVIP, "INGRESS_VIP")
	override(&cfg.OpenBaoService, "OPENBAO_SERVICE")
	override(&cfg.OpenBaoServiceNamespace, "OPENBAO_SERVICE_NAMESPACE")
	override(&cfg.IstioVersion, "ISTIO_VERSION")
	override(&cfg.DestinationClusterName, "DESTINATION_CLUSTER_NAME")
	override(&cfg.DestinationClusterNamespace, "DESTINATION_CLUSTER_NAMESPACE")
	override(&cfg.VaultxAPIURL, "VAULTX_API_URL")
}

func (cfg *Settings) validate() error {
	required := []struct {
		name, value string
	}{
		{"OPENBAO_URL", cfg.OpenBaoURL},
		{"OPENBAO_TOKEN", cfg.OpenBaoToken},
		{"OPENBAO_SERVICE", cfg.OpenBaoService},
		{"OPENBAO_SERVICE_NAMESPACE", cfg.OpenBaoServiceNamespace},
		{"ISTIO_VERSION", cfg.IstioVersion},
		{"DESTINATION_CLUSTER_NAME", cfg.DestinationClusterName},
		{"DESTINATION_CLUSTER_NAMESPACE", cfg.DestinationClusterNamespace},
		{"VAULTX_API_URL / vaultxApiURL", cfg.VaultxAPIURL},
	}
	for _, r := range required {
		if r.value == "" {
			return fmt.Errorf("%s is required", r.name)
		}
	}
	return nil
}

func FetchKubeconfig(s *Settings) (*rest.Config, error) {
	if s.DestinationClusterName == "" && s.DestinationClusterNamespace == "" {
		return nil, errors.Errorf("did not provide either of dest clustername or namespace")
	}

	restConfig, err := rest.InClusterConfig()
	if err != nil {
		return nil, errors.Errorf("error building kubeconfig: %v", err)
	}

	k8sClient, err := kubernetes.NewForConfig(restConfig)
	if err != nil {
		return nil, errors.Errorf("error creating Kubernetes client: %v", err)
	}

	secretName := fmt.Sprintf("%s-kubeconfig", s.DestinationClusterName)
	secret, err := k8sClient.CoreV1().Secrets(s.DestinationClusterNamespace).Get(context.TODO(), secretName, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf(
			"fetch destination kubeconfig secret %q in namespace %q (cluster name from DESTINATION_CLUSTER_NAME): %w",
			secretName, s.DestinationClusterNamespace, err,
		)
	}

	kubeconfigData, ok := secret.Data["value"]
	if !ok {
		return nil, fmt.Errorf("key 'value' not found in secret '%s'", secretName)
	}

	destConfig, err := clientcmd.RESTConfigFromKubeConfig(kubeconfigData)
	if err != nil {
		return nil, fmt.Errorf("failed to build destination rest config: %w", err)
	}

	return destConfig, nil
}
