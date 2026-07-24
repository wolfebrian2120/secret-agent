package generator

import (
	"context"
	"os"
	"os/exec"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/ForgeRock/secret-agent/api/v1alpha1"
	"github.com/ForgeRock/secret-agent/pkg/secretsmanager"
	"github.com/pkg/errors"
)

// NewExportCert creates a new export-cert manager
func NewExportCert(key *v1alpha1.KeyConfig, c client.Client, ns string) (KeyMgr, error) {
	return &ExportCert{
		keyConfig: key,
		client:    c,
		namespace: ns,
	}, nil
}

// ExportCert exports an X.509 certificate (PEM) from a keystore entry
type ExportCert struct {
	keyConfig    *v1alpha1.KeyConfig
	client       client.Client
	namespace    string
	exportedData []byte
}

func (e *ExportCert) References() ([]string, []string)                       { return nil, nil }
func (e *ExportCert) LoadReferenceData(data map[string][]byte) error         { return nil }
func (e *ExportCert) LoadSecretFromManager(ctx context.Context, sm secretsmanager.SecretManager, secretManagerKeyNamespace string) error {
	return nil
}
func (e *ExportCert) EnsureSecretManager(ctx context.Context, sm secretsmanager.SecretManager, secretManagerKeyNamespace string) error {
	return nil
}

func (e *ExportCert) LoadFromData(secData map[string][]byte) {
	if data, ok := secData[e.keyConfig.Name]; ok {
		e.exportedData = data
	}
}

func (e *ExportCert) Generate() error {
	spec := e.keyConfig.Spec.CertSpec
	if spec == nil {
		return errors.New("certSpec is required for exportcert")
	}
	if spec.Alias == "" {
		return errors.New("alias is required")
	}
	if spec.SourceKeystore == "" {
		return errors.New("sourceKeystore is required")
	}

	storeType := "PKCS12"
	if spec.StoreType != "" {
		storeType = strings.ToUpper(spec.StoreType)
	}

	// ----- source keystore -----
	ksSecretName, ksKeyName := handleRefPath(spec.SourceKeystore)
	if ksSecretName == "" || ksKeyName == "" {
		return errors.New("invalid sourceKeystore reference (use secret-name/key-name)")
	}

	keystoreSecret := &corev1.Secret{}
	if err := e.client.Get(context.Background(),
		types.NamespacedName{Name: ksSecretName, Namespace: e.namespace}, keystoreSecret); err != nil {
		return errors.Wrap(err, "failed to load source keystore secret")
	}
	keystoreData, ok := keystoreSecret.Data[ksKeyName]
	if !ok {
		return errors.Errorf("key %s not found in secret %s", ksKeyName, ksSecretName)
	}

	// ----- storePass (required) -----
	storePassStr := ""
	if spec.StorePass != "" {
		sName, sKey := handleRefPath(spec.StorePass)
		sSecret := &corev1.Secret{}
		if err := e.client.Get(context.Background(),
			types.NamespacedName{Name: sName, Namespace: e.namespace}, sSecret); err != nil {
			return errors.Wrap(err, "failed to load storePass")
		}
		if data, ok := sSecret.Data[sKey]; ok {
			storePassStr = string(data)
		}
	}
	if storePassStr == "" {
		return errors.New("storePass is required")
	}

	// Write keystore to temp file
	tmpKS, err := os.CreateTemp("", "keystore-*.tmp")
	if err != nil {
		return errors.Wrap(err, "failed to create temp keystore file")
	}
	defer os.Remove(tmpKS.Name())
	if _, err := tmpKS.Write(keystoreData); err != nil {
		tmpKS.Close()
		return errors.Wrap(err, "failed to write temp keystore")
	}
	tmpKS.Close()

	// Output file for the PEM
	tmpCert, err := os.CreateTemp("", "cert-*.pem")
	if err != nil {
		return errors.Wrap(err, "failed to create temp cert file")
	}
	tmpCert.Close()
	defer os.Remove(tmpCert.Name())

	// keytool -exportcert -rfc → PEM
	args := []string{
		"-exportcert",
		"-alias", spec.Alias,
		"-keystore", tmpKS.Name(),
		"-storetype", storeType,
		"-storepass", storePassStr,
		"-rfc",
		"-file", tmpCert.Name(),
	}

	// BCFKS needs the FIPS provider (same pattern used elsewhere)
	if storeType == "BCFKS" {
		args = append(args,
			"-providerclass", "org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider",
			"-providerpath", "/opt/bc-fips/bc-fips.jar",
		)
	}

	cmd := exec.Command("keytool", args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return errors.Wrapf(err, "keytool -exportcert failed: %s", string(output))
	}

	pemBytes, err := os.ReadFile(tmpCert.Name())
	if err != nil {
		return errors.Wrap(err, "failed to read exported certificate")
	}
	if len(pemBytes) == 0 {
		return errors.New("exported certificate is empty")
	}

	e.exportedData = pemBytes
	return nil
}

func (e *ExportCert) IsEmpty() bool {
	return len(e.exportedData) == 0
}

func (e *ExportCert) ToKubernetes(secObject *corev1.Secret) {
	if secObject.Data == nil {
		secObject.Data = make(map[string][]byte)
	}
	secObject.Data[e.keyConfig.Name] = e.exportedData
}

func (e *ExportCert) InSecret(secObject *corev1.Secret) bool {
	if secObject.Data == nil {
		return false
	}
	_, ok := secObject.Data[e.keyConfig.Name]
	return ok
}
