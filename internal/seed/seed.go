package seed

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/elevenware/local-kms/internal/kms"
	"gopkg.in/yaml.v3"
)

type Config struct {
	Keys []KeyEntry `yaml:"keys"`
}

type KeyEntry struct {
	KeyID           string   `yaml:"keyId"`
	Description     string   `yaml:"description"`
	Aliases         []string `yaml:"aliases"`
	KeyUsage        string   `yaml:"keyUsage"`
	KeySpec         string   `yaml:"keySpec"`
	PrivateKeyFile  string   `yaml:"privateKeyFile"`
	KeyMaterialFile string   `yaml:"keyMaterialFile"`
}

func LoadFile(path string, store *kms.Store) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("parse seed file: %w", err)
	}
	baseDir := filepath.Dir(path)
	for i, entry := range cfg.Keys {
		if err := apply(entry, baseDir, store); err != nil {
			return fmt.Errorf("seed key #%d: %w", i+1, err)
		}
	}
	return nil
}

func apply(e KeyEntry, baseDir string, store *kms.Store) error {
	spec := kms.KeySpec(e.KeySpec)
	usage := kms.KeyUsage(e.KeyUsage)

	k := &kms.Key{
		Metadata: kms.KeyMetadata{
			KeyID:       e.KeyID,
			Description: e.Description,
		},
	}

	switch {
	case e.KeyMaterialFile != "":
		material, err := os.ReadFile(resolvePath(baseDir, e.KeyMaterialFile))
		if err != nil {
			return err
		}
		if len(material) != 32 {
			return fmt.Errorf("symmetric key material must be 32 bytes, got %d", len(material))
		}
		k.Symmetric = material
		if spec == "" {
			spec = kms.SpecSymmetricDefault
		}
		if usage == "" {
			usage = kms.UsageEncryptDecrypt
		}
	case e.PrivateKeyFile != "":
		priv, err := kms.LoadPrivateKeyPEM(resolvePath(baseDir, e.PrivateKeyFile))
		if err != nil {
			return err
		}
		k.Private = priv
		derivedSpec, err := kms.SpecFromPrivateKey(priv)
		if err != nil {
			return err
		}
		if spec != "" && spec != derivedSpec {
			return fmt.Errorf("declared keySpec %s does not match key file (%s)", spec, derivedSpec)
		}
		spec = derivedSpec
		if usage == "" {
			usage = kms.UsageSignVerify
		}
	default:
		return errors.New("entry must set either keyMaterialFile or privateKeyFile")
	}

	k.Metadata.KeySpec = spec
	k.Metadata.KeyUsage = usage
	k.Metadata.Origin = "EXTERNAL"

	if err := store.Put(k); err != nil {
		return err
	}
	for _, alias := range e.Aliases {
		if err := store.PutAlias(alias, k.Metadata.KeyID); err != nil {
			return fmt.Errorf("alias %s: %w", alias, err)
		}
	}
	return nil
}

func resolvePath(base, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(base, p)
}
