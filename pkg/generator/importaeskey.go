package generator

import (
	"context"
	"os"
	"os/exec"
        "fmt"
        "strings"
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
	fmt.Printf("=== ImportAesKey.Generate started for %s ===\n", i.keyConfig.Name)

	spec := i.keyConfig.Spec.AesKeySpec
	if spec == nil {
		return errors.New("aesKeySpec is required for importaeskey")
	}

	// ---------- Resolve key value ----------
	keyHex := spec.KeyHex
	if spec.SecretRef != "" {
		secretName, keyName := handleRefPath(spec.SecretRef)
		if secretName == "" || keyName == "" {
			return errors.New("invalid secretRef")
		}
		srcSecret := &corev1.Secret{}
		if err := i.client.Get(context.Background(), types.NamespacedName{Name: secretName, Namespace: i.namespace}, srcSecret); err != nil {
			return errors.Wrap(err, "failed to load SecretRef")
		}
		data, ok := srcSecret.Data[keyName]
		if !ok {
			return errors.Errorf("key %s not found in %s", keyName, secretName)
		}
		keyHex = string(data)
	}
	if keyHex == "" {
		return errors.New("keyHex or secretRef is required")
	}

	// ---------- Resolve storePass ----------
	storePassStr := ""
	if spec.StorePass != "" {
		sName, sKey := handleRefPath(spec.StorePass)
		sSecret := &corev1.Secret{}
		if err := i.client.Get(context.Background(), types.NamespacedName{Name: sName, Namespace: i.namespace}, sSecret); err != nil {
			return errors.Wrap(err, "failed to load storePass")
		}
		if data, ok := sSecret.Data[sKey]; ok {
			storePassStr = string(data)
		}
	}
	if storePassStr == "" {
		return errors.New("storePass is required")
	}

	// ---------- Resolve keyPass (optional, fall back to storePass) ----------
	keyPassStr := storePassStr
	if spec.KeyPass != "" {
		kName, kKey := handleRefPath(spec.KeyPass)
		kSecret := &corev1.Secret{}
		if err := i.client.Get(context.Background(), types.NamespacedName{Name: kName, Namespace: i.namespace}, kSecret); err != nil {
			return errors.Wrap(err, "failed to load keyPass")
		}
		if data, ok := kSecret.Data[kKey]; ok {
			keyPassStr = string(data)
		}
	}

	// ---------- Resolve + load keystore ----------
	ksSecretName, ksKeyName := handleRefPath(spec.SourceKeystore)
	if ksSecretName == "" || ksKeyName == "" {
		return errors.New("invalid sourceKeystore")
	}

	keystoreSecret := &corev1.Secret{}
	if err := i.client.Get(context.Background(), types.NamespacedName{Name: ksSecretName, Namespace: i.namespace}, keystoreSecret); err != nil {
		return errors.Wrap(err, "failed to load keystore secret")
	}
	keystoreData, ok := keystoreSecret.Data[ksKeyName]
	if !ok {
		return errors.Errorf("key %s not found in secret %s", ksKeyName, ksSecretName)
	}

	// Write to temp file
	tmpFile, err := os.CreateTemp("", "keystore-*.bcfks")
	if err != nil {
		return errors.Wrap(err, "create temp file")
	}
	defer os.Remove(tmpFile.Name())
	if _, err := tmpFile.Write(keystoreData); err != nil {
		tmpFile.Close()
		return errors.Wrap(err, "write temp file")
	}
	tmpFile.Close()

        // Check if the alias already exists using keytool
        listCmd := exec.Command("keytool",
	    "-list",
	    "-keystore", tmpFile.Name(),
	    "-storetype", "BCFKS",
	    "-storepass", storePassStr,
	    "-providerclass", "org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider",
	    "-providerpath", "/opt/bc-fips/bc-fips.jar",
        )

        listOut, err := listCmd.CombinedOutput()
        if err == nil {
	    // keytool -list succeeded – check if our alias is present
	    if strings.Contains(string(listOut), spec.Alias) {
		fmt.Printf("Alias %s already exists in keystore – skipping import\n", spec.Alias)
		return nil
	    }
        } else {
	    // If list fails we still try the import (safer than skipping)
	    fmt.Printf("keytool -list failed (will still attempt import): %s\n", string(listOut))
        }

	fmt.Printf("Calling AESKeystoreTool import on temp file %s (alias=%s)\n", tmpFile.Name(), spec.Alias)

	// Run Java tool – pass the *resolved* passwords
	cmd := exec.Command("java",
		"-cp", "/opt/gen:/opt/bc-fips/bc-fips.jar",
		"AESKeystoreTool", "import",
		tmpFile.Name(),
		storePassStr,
		keyPassStr,          // use resolved keyPass
		spec.Alias,
		keyHex,
		"BCFKS",
	)
	output, err := cmd.CombinedOutput()
	fmt.Printf("Java tool output: %s\n", string(output))
	if err != nil {
		return errors.Wrapf(err, "AESKeystoreTool import failed: %s", string(output))
	}

	// Re-read modified keystore
	updatedKeystore, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		return errors.Wrap(err, "read updated keystore")
	}
	fmt.Printf("Import successful. New keystore size: %d bytes\n", len(updatedKeystore))

	// Update the *target* keystore secret (keep existing ResourceVersion)
	keystoreSecret.Data[ksKeyName] = updatedKeystore
	if err := i.client.Update(context.Background(), keystoreSecret); err != nil {
		return errors.Wrap(err, "failed to update keystore secret")
	}
	fmt.Printf("Successfully updated secret %s/%s\n", ksSecretName, ksKeyName)

	return nil
}

func (i *ImportAesKey) LoadFromData(secData map[string][]byte) {
	// No output data
}

func (i *ImportAesKey) IsEmpty() bool {
	return true
}

func (i *ImportAesKey) ToKubernetes(secObject *corev1.Secret) {
	// No direct data
}

func (i *ImportAesKey) InSecret(secObject *corev1.Secret) bool {
	return true
}
