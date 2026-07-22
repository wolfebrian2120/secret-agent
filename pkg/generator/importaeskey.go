package generator

import (
	"context"
	"os"
	"os/exec"
        "fmt"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/ForgeRock/secret-agent/api/v1alpha1"
	"github.com/ForgeRock/secret-agent/pkg/secretsmanager"
	"github.com/pkg/errors"
)

// NewImportAesKey creates a new import AES key manager
func NewImportAesKey(key *v1alpha1.KeyConfig, c client.Client, ns string) (KeyMgr, error) {
	return &ImportAesKey{
		keyConfig: key,
		client:    c,
		namespace: ns,
	}, nil
}

// ImportAesKey imports AES key into keystore and updates the secret
type ImportAesKey struct {
	keyConfig *v1alpha1.KeyConfig
	client    client.Client
	namespace string
}

func (i *ImportAesKey) References() ([]string, []string) {
	return nil, nil
}

func (i *ImportAesKey) LoadReferenceData(data map[string][]byte) error {
	return nil
}

func (i *ImportAesKey) LoadSecretFromManager(ctx context.Context, sm secretsmanager.SecretManager, secretManagerKeyNamespace string) error {
	return nil
}

func (i *ImportAesKey) EnsureSecretManager(ctx context.Context, sm secretsmanager.SecretManager, secretManagerKeyNamespace string) error {
	return nil
}

func (i *ImportAesKey) Generate() error {
        fmt.Printf("Inside Generate function of ImportAesKey")
	spec := i.keyConfig.Spec.AesKeySpec
	if spec == nil {
		return errors.New("aesKeySpec is required for importaeskey")
	}


	// Resolve key value
	keyHex := spec.KeyHex
	if spec.SecretRef != "" {
		secretName, keyName := handleRefPath(spec.SecretRef)
		if secretName == "" || keyName == "" {
			return errors.New("invalid secretRef. Use secret-name/key-name")
		}

		srcSecret := &corev1.Secret{}
		err := i.client.Get(context.Background(), types.NamespacedName{Name: secretName, Namespace: i.namespace}, srcSecret)
		if err != nil {
			return errors.Wrap(err, "failed to load key value secret")
		}

		data, ok := srcSecret.Data[keyName]
		if !ok {
			return errors.Errorf("key %s not found in secret %s", keyName, secretName)
		}
		keyHex = string(data)
	}

	if keyHex == "" {
		return errors.New("keyHex or secretRef is required")
	}

	// Resolve keystore
	keystoreSecretName, keystoreKeyName := handleRefPath(spec.SourceKeystore)
	if keystoreSecretName == "" || keystoreKeyName == "" {
		return errors.New("invalid sourceKeystore reference")
	}

	// Load the keystore secret
	keystoreSecret := &corev1.Secret{}
	err := i.client.Get(context.Background(), types.NamespacedName{Name: keystoreSecretName, Namespace: i.namespace}, keystoreSecret)
	if err != nil {
		return errors.Wrap(err, "failed to load keystore secret")
	}

	keystoreData, ok := keystoreSecret.Data[keystoreKeyName]
	if !ok {
		return errors.Errorf("key %s not found in secret %s", keystoreKeyName, keystoreSecretName)
	}

	// Write to temp file
	tmpFile, err := os.CreateTemp("", "keystore-*.bcfks")
	if err != nil {
		return errors.Wrap(err, "failed to create temp keystore file")
	}
	defer os.Remove(tmpFile.Name())

	if _, err := tmpFile.Write(keystoreData); err != nil {
		tmpFile.Close()
		return errors.Wrap(err, "failed to write temp keystore")
	}
	tmpFile.Close()

	// Run the Java import
	cmd := exec.Command("java",
		"-cp", "/opt/gen:/opt/bc-fips/bc-fips.jar",
		"AESKeystoreTool", "import",
		tmpFile.Name(),
		spec.StorePass,
		spec.Alias,
		keyHex,
		"BCFKS",
	)

	output, err := cmd.CombinedOutput()
	if err != nil {
		return errors.Wrapf(err, "AESKeystoreTool import failed: %s", string(output))
	}

	// Re-read the modified keystore
	updatedKeystore, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		return errors.Wrap(err, "failed to read updated keystore")
	}

        fmt.Printf("Import successful for alias %s. Updated keystore size: %d bytes", spec.Alias, len(updatedKeystore))

	// Update the Kubernetes Secret
	keystoreSecret.Data[keystoreKeyName] = updatedKeystore
	if err := i.client.Update(context.Background(), keystoreSecret); err != nil {
		return errors.Wrap(err, "failed to update keystore secret")
	}
        fmt.Printf("Updated Kubernetes secret %s with new keystore content", keystoreSecretName)

	return nil
}

func (i *ImportAesKey) LoadFromData(secData map[string][]byte) {
	// No output data
}

func (i *ImportAesKey) IsEmpty() bool {
	return false
}

func (i *ImportAesKey) ToKubernetes(secObject *corev1.Secret) {
	// No direct data
}

func (i *ImportAesKey) InSecret(secObject *corev1.Secret) bool {
	return true
}
