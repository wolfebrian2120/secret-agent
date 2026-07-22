package generator

import (
        "encoding/json"
        "strings"
	"context"
	"os"
	"os/exec"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/ForgeRock/secret-agent/api/v1alpha1"
	"github.com/ForgeRock/secret-agent/pkg/secretsmanager"
	"github.com/pkg/errors"
)

// NewExportAesKey creates a new export AES key manager
func NewExportAesKey(key *v1alpha1.KeyConfig, c client.Client, ns string) (KeyMgr, error) {
	return &ExportAesKey{
		keyConfig: key,
		client:    c,
		namespace: ns,
	}, nil
}

// ExportAesKey exports AES key from keystore
type ExportAesKey struct {
	keyConfig    *v1alpha1.KeyConfig
	client       client.Client
	namespace    string
	exportedData []byte
}

func (e *ExportAesKey) References() ([]string, []string) {
	return nil, nil
}

func (e *ExportAesKey) LoadReferenceData(data map[string][]byte) error {
	return nil
}

func (e *ExportAesKey) LoadSecretFromManager(ctx context.Context, sm secretsmanager.SecretManager, secretManagerKeyNamespace string) error {
	return nil
}

func (e *ExportAesKey) EnsureSecretManager(ctx context.Context, sm secretsmanager.SecretManager, secretManagerKeyNamespace string) error {
	return nil
}

/*func (e *ExportAesKey) Generate() error {
	spec := e.keyConfig.Spec.AesKeySpec
	if spec == nil {
		return errors.New("aesKeySpec is required for exportaeskey")
	}

	// Resolve source keystore reference
	secretName, keyName := handleRefPath(spec.SourceKeystore)
	if secretName == "" || keyName == "" {
		return errors.New("invalid sourceKeystore reference. Use secret-name/key-name")
	}

	// Load the source secret
	srcSecret := &corev1.Secret{}
	err := e.client.Get(context.Background(), types.NamespacedName{Name: secretName, Namespace: e.namespace}, srcSecret)
	if err != nil {
		return errors.Wrap(err, "failed to load source keystore secret")
	}

	keystoreData, ok := srcSecret.Data[keyName]
	if !ok {
		return errors.Errorf("key %s not found in secret %s", keyName, secretName)
	}

	// Write to temporary file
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

	// Call the Java tool
	cmd := exec.Command("java",
		"-cp", "/opt/gen:/opt/bc-fips/bc-fips.jar",
		"AESKeystoreTool", "export",
		tmpFile.Name(),
		spec.StorePass,
		spec.Alias,
		"BCFKS",
	)

	output, err := cmd.CombinedOutput()
	if err != nil {
		return errors.Wrapf(err, "AESKeystoreTool export failed: %s", string(output))
	}

	e.exportedData = output
	return nil
}
*/
func (e *ExportAesKey) LoadFromData(secData map[string][]byte) {
	if data, ok := secData[e.keyConfig.Name]; ok {
		e.exportedData = data
	}
}
func (e *ExportAesKey) Generate() error {
	spec := e.keyConfig.Spec.AesKeySpec
	if spec == nil {
		return errors.New("aesKeySpec is required for exportaeskey")
	}

	// 1. Resolve and load the source keystore
	keystoreSecretName, keystoreKeyName := handleRefPath(spec.SourceKeystore)
	if keystoreSecretName == "" || keystoreKeyName == "" {
		return errors.New("invalid sourceKeystore reference. Use secret-name/key-name")
	}

	keystoreSecret := &corev1.Secret{}
	err := e.client.Get(context.Background(), types.NamespacedName{Name: keystoreSecretName, Namespace: e.namespace}, keystoreSecret)
	if err != nil {
		return errors.Wrap(err, "failed to load source keystore secret")
	}

	keystoreData, ok := keystoreSecret.Data[keystoreKeyName]
	if !ok {
		return errors.Errorf("key %s not found in secret %s", keystoreKeyName, keystoreSecretName)
	}

	// 2. Load storePass
	storePassSecretName, storePassKey := handleRefPath(spec.StorePass)
	if storePassSecretName == "" {
		return errors.New("invalid storePass reference")
	}

	storePassSecret := &corev1.Secret{}
	err = e.client.Get(context.Background(), types.NamespacedName{Name: storePassSecretName, Namespace: e.namespace}, storePassSecret)
	if err != nil {
		return errors.Wrap(err, "failed to load storePass secret")
	}

	storePassBytes, ok := storePassSecret.Data[storePassKey]
	if !ok {
		return errors.Errorf("key %s not found in secret %s", storePassKey, storePassSecretName)
	}
	storePassStr := string(storePassBytes)

	// 3. Load keyPass (if provided)
	keyPassStr := storePassStr // default to storePass
	if spec.KeyPass != "" {
		keyPassSecretName, keyPassKey := handleRefPath(spec.KeyPass)
		keyPassSecret := &corev1.Secret{}
		err = e.client.Get(context.Background(), types.NamespacedName{Name: keyPassSecretName, Namespace: e.namespace}, keyPassSecret)
		if err != nil {
			return errors.Wrap(err, "failed to load keyPass secret")
		}
		keyPassBytes, ok := keyPassSecret.Data[keyPassKey]
		if !ok {
			return errors.Errorf("key %s not found in secret %s", keyPassKey, keyPassSecretName)
		}
		keyPassStr = string(keyPassBytes)
	}

	// 4. Write keystore to temp file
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

	// 5. Call the Java tool
	cmd := exec.Command("java",
		"-cp", "/opt/gen:/opt/bc-fips/bc-fips.jar",
		"AESKeystoreTool", "export",
		tmpFile.Name(),
		storePassStr,
                keyPassStr,
		spec.Alias,
		"BCFKS",
	)

	output, err := cmd.CombinedOutput()
	if err != nil {
		return errors.Wrapf(err, "AESKeystoreTool export failed: %s", string(output))
	}

        // Strip JVM warnings and find the JSON line
	lines := strings.Split(string(output), "\n")
	var jsonLine string
	for _, line := range lines {
		if strings.Contains(line, "{\"status\"") {
			jsonLine = line
			break
		}
	}

	if jsonLine == "" {
		return errors.New("no JSON output found from AESKeystoreTool")
	}

        // Parse JSON
	var result map[string]interface{}
	if err := json.Unmarshal([]byte(jsonLine), &result); err != nil {
		return errors.Wrapf(err, "failed to parse JSON: %s", jsonLine)
	}

	if status, ok := result["status"].(string); ok && strings.Contains(status, "ERROR") {
		msg := result["message"]
		return errors.Errorf("AESKeystoreTool error: %v", msg)
	}

	// Store the hex value (or base64 if preferred)
	if hex, ok := result["hex"].(string); ok {
		e.exportedData = []byte(hex)
	} else if base64, ok := result["base64"].(string); ok {
		e.exportedData = []byte(base64)
	} else {
		return errors.New("no key data found in Java tool output")
	}

	return nil
}

func (e *ExportAesKey) IsEmpty() bool {
	return len(e.exportedData) == 0
}

func (e *ExportAesKey) ToKubernetes(secObject *corev1.Secret) {
	if secObject.Data == nil {
		secObject.Data = make(map[string][]byte)
	}
	secObject.Data[e.keyConfig.Name] = e.exportedData
}

func (e *ExportAesKey) InSecret(secObject *corev1.Secret) bool {
	if secObject.Data == nil {
		return false
	}
	_, ok := secObject.Data[e.keyConfig.Name]
	return ok
}
