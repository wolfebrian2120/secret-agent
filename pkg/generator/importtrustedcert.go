package generator

import (
	"context"
	"fmt"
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

// NewImportTrustedCert creates a new import-trusted-cert manager
func NewImportTrustedCert(key *v1alpha1.KeyConfig, c client.Client, ns string) (KeyMgr, error) {
	return &ImportTrustedCert{
		keyConfig: key,
		client:    c,
		namespace: ns,
	}, nil
}

// ImportTrustedCert imports a PEM certificate as a trusted cert into an existing keystore
// and updates the keystore secret.
type ImportTrustedCert struct {
	keyConfig *v1alpha1.KeyConfig
	client    client.Client
	namespace string
}

func (i *ImportTrustedCert) References() ([]string, []string)                       { return nil, nil }
func (i *ImportTrustedCert) LoadReferenceData(data map[string][]byte) error         { return nil }
func (i *ImportTrustedCert) LoadSecretFromManager(ctx context.Context, sm secretsmanager.SecretManager, secretManagerKeyNamespace string) error {
	return nil
}
func (i *ImportTrustedCert) EnsureSecretManager(ctx context.Context, sm secretsmanager.SecretManager, secretManagerKeyNamespace string) error {
	return nil
}

func (i *ImportTrustedCert) Generate() error {
	fmt.Printf("=== ImportTrustedCert.Generate started for %s ===\n", i.keyConfig.Name)

	spec := i.keyConfig.Spec.CertSpec
	if spec == nil {
		return errors.New("certSpec is required for importtrustedcert")
	}
	if spec.Alias == "" {
		return errors.New("alias is required")
	}
	if spec.SourceKeystore == "" {
		return errors.New("sourceKeystore is required")
	}
	if spec.CertRef == "" {
		return errors.New("certRef is required")
	}

	storeType := "PKCS12"
	if spec.StoreType != "" {
		storeType = strings.ToUpper(spec.StoreType)
	}

	// ---------- Resolve PEM certificate ----------
	certSecretName, certKeyName := handleRefPath(spec.CertRef)
	if certSecretName == "" || certKeyName == "" {
		return errors.New("invalid certRef (use secret-name/key-name)")
	}

	certSecret := &corev1.Secret{}
	if err := i.client.Get(context.Background(),
		types.NamespacedName{Name: certSecretName, Namespace: i.namespace}, certSecret); err != nil {
		return errors.Wrap(err, "failed to load certRef secret")
	}
	certPEM, ok := certSecret.Data[certKeyName]
	if !ok {
		return errors.Errorf("key %s not found in secret %s", certKeyName, certSecretName)
	}
	if len(certPEM) == 0 {
		return errors.New("certificate data is empty")
	}

	// ---------- Resolve storePass ----------
	storePassStr := ""
	if spec.StorePass != "" {
		sName, sKey := handleRefPath(spec.StorePass)
		sSecret := &corev1.Secret{}
		if err := i.client.Get(context.Background(),
			types.NamespacedName{Name: sName, Namespace: i.namespace}, sSecret); err != nil {
			return errors.Wrap(err, "failed to load storePass")
		}
		if data, ok := sSecret.Data[sKey]; ok {
			storePassStr = string(data)
		}
	}
	if storePassStr == "" {
		return errors.New("storePass is required")
	}

	// ---------- Resolve + load keystore ----------
	ksSecretName, ksKeyName := handleRefPath(spec.SourceKeystore)
	if ksSecretName == "" || ksKeyName == "" {
		return errors.New("invalid sourceKeystore")
	}

	keystoreSecret := &corev1.Secret{}
	if err := i.client.Get(context.Background(),
		types.NamespacedName{Name: ksSecretName, Namespace: i.namespace}, keystoreSecret); err != nil {
		return errors.Wrap(err, "failed to load keystore secret")
	}
	keystoreData, ok := keystoreSecret.Data[ksKeyName]
	if !ok {
		return errors.Errorf("key %s not found in secret %s", ksKeyName, ksSecretName)
	}

	// Write keystore to temp file
	tmpKS, err := os.CreateTemp("", "keystore-*.tmp")
	if err != nil {
		return errors.Wrap(err, "create temp keystore file")
	}
	defer os.Remove(tmpKS.Name())
	if _, err := tmpKS.Write(keystoreData); err != nil {
		tmpKS.Close()
		return errors.Wrap(err, "write temp keystore")
	}
	tmpKS.Close()

	// Write PEM cert to temp file
	tmpCert, err := os.CreateTemp("", "cert-*.pem")
	if err != nil {
		return errors.Wrap(err, "create temp cert file")
	}
	defer os.Remove(tmpCert.Name())
	if _, err := tmpCert.Write(certPEM); err != nil {
		tmpCert.Close()
		return errors.Wrap(err, "write temp cert")
	}
	tmpCert.Close()

	// Optional: skip if alias already exists (same pattern as importaeskey)
	listArgs := []string{
		"-list",
		"-keystore", tmpKS.Name(),
		"-storetype", storeType,
		"-storepass", storePassStr,
	}
	if storeType == "BCFKS" {
		listArgs = append(listArgs,
			"-providerclass", "org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider",
			"-providerpath", "/opt/bc-fips/bc-fips.jar",
		)
	}
	listCmd := exec.Command("keytool", listArgs...)
	listOut, err := listCmd.CombinedOutput()
	if err == nil && strings.Contains(string(listOut), spec.Alias) {
		fmt.Printf("Alias %s already exists – skipping import\n", spec.Alias)
		return nil
	}

	fmt.Printf("Calling keytool -importcert (storeType=%s, alias=%s)\n", storeType, spec.Alias)

	// keytool -importcert -trustcacerts -noprompt
	args := []string{
		"-importcert",
		"-trustcacerts",
		"-noprompt",
		"-alias", spec.Alias,
		"-file", tmpCert.Name(),
		"-keystore", tmpKS.Name(),
		"-storetype", storeType,
		"-storepass", storePassStr,
	}

	if storeType == "BCFKS" {
		args = append(args,
			"-providerclass", "org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider",
			"-providerpath", "/opt/bc-fips/bc-fips.jar",
		)
	}

	cmd := exec.Command("keytool", args...)
	output, err := cmd.CombinedOutput()
	fmt.Printf("keytool output: %s\n", string(output))
	if err != nil {
		return errors.Wrapf(err, "keytool -importcert failed: %s", string(output))
	}

	// Re-read the modified keystore
	updatedKeystore, err := os.ReadFile(tmpKS.Name())
	if err != nil {
		return errors.Wrap(err, "read updated keystore")
	}
	fmt.Printf("Import successful. New keystore size: %d bytes\n", len(updatedKeystore))

	// Update the target keystore secret
	keystoreSecret.Data[ksKeyName] = updatedKeystore
	if err := i.client.Update(context.Background(), keystoreSecret); err != nil {
		return errors.Wrap(err, "failed to update keystore secret")
	}
	fmt.Printf("Successfully updated secret %s/%s\n", ksSecretName, ksKeyName)

	return nil
}

func (i *ImportTrustedCert) LoadFromData(secData map[string][]byte) {}
func (i *ImportTrustedCert) IsEmpty() bool                          { return true }
func (i *ImportTrustedCert) ToKubernetes(secObject *corev1.Secret)  {}
func (i *ImportTrustedCert) InSecret(secObject *corev1.Secret) bool { return true }
