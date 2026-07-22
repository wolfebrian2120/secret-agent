package generator

import (
	"context"
	"os/exec"

	corev1 "k8s.io/api/core/v1"

	"github.com/ForgeRock/secret-agent/api/v1alpha1"
	"github.com/ForgeRock/secret-agent/pkg/secretsmanager"
	"github.com/pkg/errors"
)

// NewImportAesKey creates a new import AES key manager
func NewImportAesKey(key *v1alpha1.KeyConfig) (KeyMgr, error) {
	return &ImportAesKey{
		keyConfig: key,
	}, nil
}

// ImportAesKey imports AES key into keystore
type ImportAesKey struct {
	keyConfig *v1alpha1.KeyConfig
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
	spec := i.keyConfig.Spec.AesKeySpec
	if spec == nil {
		return errors.New("aesKeySpec is required for importaeskey")
	}

	if spec.KeyHex == "" {
		return errors.New("keyHex is required for import")
	}

	// Call the Java tool for import
	cmd := exec.Command("java",
		"-cp", "/opt/gen:/opt/bc-fips/bc-fips.jar",
		"AESKeystoreTool", "import",
		spec.SourceKeystore,
		spec.StorePass,
		spec.Alias,
		spec.KeyHex,
		"BCFKS", // or detect from storeType
	)

	output, err := cmd.CombinedOutput()
	if err != nil {
		return errors.Wrapf(err, "AESKeystoreTool import failed: %s", string(output))
	}

	return nil
}

func (i *ImportAesKey) LoadFromData(secData map[string][]byte) {
	// No data to load for import
}

func (i *ImportAesKey) IsEmpty() bool {
	return false // Import is always "generated"
}

func (i *ImportAesKey) ToKubernetes(secObject *corev1.Secret) {
	// Import does not produce a new secret value
}

func (i *ImportAesKey) InSecret(secObject *corev1.Secret) bool {
	return true // Import is side-effect on keystore
}
