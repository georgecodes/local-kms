package kms

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// FileBackend persists keys and aliases to a directory.
//
//	<dir>/keys/<keyId>.json        — KeyMetadata
//	<dir>/keys/<keyId>.material    — raw symmetric bytes (symmetric keys only)
//	<dir>/keys/<keyId>.pem         — PKCS#8 PEM (asymmetric keys only)
//	<dir>/aliases.json             — alias -> keyId map
type FileBackend struct {
	dir string
}

func NewFileBackend(dir string) (*FileBackend, error) {
	if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o755); err != nil {
		return nil, err
	}
	return &FileBackend{dir: dir}, nil
}

func (f *FileBackend) keyMetaPath(id string) string {
	return filepath.Join(f.dir, "keys", id+".json")
}
func (f *FileBackend) keyMaterialPath(id string) string {
	return filepath.Join(f.dir, "keys", id+".material")
}
func (f *FileBackend) keyPEMPath(id string) string {
	return filepath.Join(f.dir, "keys", id+".pem")
}
func (f *FileBackend) aliasPath() string {
	return filepath.Join(f.dir, "aliases.json")
}

func (f *FileBackend) SaveKey(k *Key) error {
	meta, err := json.MarshalIndent(k.Metadata, "", "  ")
	if err != nil {
		return err
	}
	if err := atomicWrite(f.keyMetaPath(k.Metadata.KeyID), meta, 0o600); err != nil {
		return err
	}
	if k.Metadata.KeySpec.IsSymmetric() {
		return atomicWrite(f.keyMaterialPath(k.Metadata.KeyID), k.Symmetric, 0o600)
	}
	pemBytes, err := MarshalPrivateKeyPEM(k.Private)
	if err != nil {
		return err
	}
	return atomicWrite(f.keyPEMPath(k.Metadata.KeyID), pemBytes, 0o600)
}

func (f *FileBackend) SaveAliases(aliases map[string]string) error {
	data, err := json.MarshalIndent(aliases, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(f.aliasPath(), data, 0o600)
}

func (f *FileBackend) Load(store *Store) error {
	keysDir := filepath.Join(f.dir, "keys")
	entries, err := os.ReadDir(keysDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		metaBytes, err := os.ReadFile(filepath.Join(keysDir, e.Name()))
		if err != nil {
			return err
		}
		var meta KeyMetadata
		if err := json.Unmarshal(metaBytes, &meta); err != nil {
			return fmt.Errorf("invalid metadata %s: %w", e.Name(), err)
		}
		k := &Key{Metadata: meta}
		if meta.KeySpec.IsSymmetric() {
			b, err := os.ReadFile(f.keyMaterialPath(meta.KeyID))
			if err != nil {
				return err
			}
			k.Symmetric = b
		} else {
			priv, err := LoadPrivateKeyPEM(f.keyPEMPath(meta.KeyID))
			if err != nil {
				return err
			}
			k.Private = priv
		}
		store.mu.Lock()
		store.keys[meta.KeyID] = k
		store.mu.Unlock()
	}

	aliasBytes, err := os.ReadFile(f.aliasPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var aliases map[string]string
	if err := json.Unmarshal(aliasBytes, &aliases); err != nil {
		return fmt.Errorf("invalid aliases.json: %w", err)
	}
	store.LoadAliases(aliases)
	return nil
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp." + randSuffix()
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func randSuffix() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
