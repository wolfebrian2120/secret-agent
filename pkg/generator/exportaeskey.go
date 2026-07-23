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

	// Resolve storeType (default to BCFKS)
	storeType := "PKCS12"
	if spec.StoreType != "" {
		storeType = strings.ToUpper(spec.StoreType)
	}

	// ---------- Resolve keystore ----------
	ksSecretName, ksKeyName := handleRefPath(spec.SourceKeystore)
	if ksSecretName == "" || ksKeyName == "" {
		return errors.New("invalid sourceKeystore reference. Use secret-name/key-name")
	}

	keystoreSecret := &corev1.Secret{}
	if err := e.client.Get(context.Background(), types.NamespacedName{Name: ksSecretName, Namespace: e.namespace}, keystoreSecret); err != nil {
		return errors.Wrap(err, "failed to load source keystore secret")
	}
	keystoreData, ok := keystoreSecret.Data[ksKeyName]
	if !ok {
		return errors.Errorf("key %s not found in secret %s", ksKeyName, ksSecretName)
	}

	// ---------- Resolve storePass ----------
	storePassStr := ""
	if spec.StorePass != "" {
		sName, sKey := handleRefPath(spec.StorePass)
		sSecret := &corev1.Secret{}
		if err := e.client.Get(context.Background(), types.NamespacedName{Name: sName, Namespace: e.namespace}, sSecret); err != nil {
			return errors.Wrap(err, "failed to load storePass")
		}
		if data, ok := sSecret.Data[sKey]; ok {
			storePassStr = string(data)
		}
	}
	if storePassStr == "" {
		return errors.New("storePass is required")
	}

	// ---------- Resolve keyPass (optional) ----------
	keyPassStr := storePassStr
	if spec.KeyPass != "" {
		kName, kKey := handleRefPath(spec.KeyPass)
		kSecret := &corev1.Secret{}
		if err := e.client.Get(context.Background(), types.NamespacedName{Name: kName, Namespace: e.namespace}, kSecret); err != nil {
			return errors.Wrap(err, "failed to load keyPass")
		}
		if data, ok := kSecret.Data[kKey]; ok {
			keyPassStr = string(data)
		}
	}

	// Write keystore to temp file
	tmpFile, err := os.CreateTemp("", "keystore-*.tmp")
	if err != nil {
		return errors.Wrap(err, "failed to create temp keystore file")
	}
	defer os.Remove(tmpFile.Name())
	if _, err := tmpFile.Write(keystoreData); err != nil {
		tmpFile.Close()
		return errors.Wrap(err, "failed to write temp keystore")
	}
	tmpFile.Close()

	// Call Java tool
	cmd := exec.Command("java",
		"-cp", "/opt/gen:/opt/bc-fips/bc-fips.jar",
		"AESKeystoreTool", "export",
		tmpFile.Name(),
		storePassStr,
		keyPassStr,
		spec.Alias,
		storeType,
	)

	output, err := cmd.CombinedOutput()
	if err != nil {
		return errors.Wrapf(err, "AESKeystoreTool export failed: %s", string(output))
	}

	// Parse JSON output (strip any JVM warnings)
	lines := strings.Split(string(output), "\n")
	var jsonLine string
	for _, line := range lines {
		if strings.Contains(line, `"status"`) {
			jsonLine = line
			break
		}
	}
	if jsonLine == "" {
		return errors.New("no JSON output found from AESKeystoreTool")
	}

	var result map[string]interface{}
	if err := json.Unmarshal([]byte(jsonLine), &result); err != nil {
		return errors.Wrapf(err, "failed to parse JSON: %s", jsonLine)
	}

	if status, ok := result["status"].(string); ok && strings.Contains(status, "ERROR") {
		return errors.Errorf("AESKeystoreTool error: %v", result["message"])
	}

	// Prefer hex, fall back to base64
	if hex, ok := result["hex"].(string); ok {
		e.exportedData = []byte(hex)
	} else if b64, ok := result["base64"].(string); ok {
		e.exportedData = []byte(b64)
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
