package kms

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

var (
	ErrNotFound       = errors.New("key not found")
	ErrAliasExists    = errors.New("alias already exists")
	ErrAliasNotFound  = errors.New("alias not found")
	ErrInvalidKeyName = errors.New("alias must start with 'alias/'")
)

type Store struct {
	mu      sync.RWMutex
	keys    map[string]*Key   // keyId -> Key
	aliases map[string]string // alias name -> keyId

	region  string
	account string
	backend Backend
}

type Backend interface {
	SaveKey(k *Key) error
	SaveAliases(aliases map[string]string) error
}

type nopBackend struct{}

func (nopBackend) SaveKey(*Key) error                  { return nil }
func (nopBackend) SaveAliases(map[string]string) error { return nil }

func NewStore(region, account string, backend Backend) *Store {
	if backend == nil {
		backend = nopBackend{}
	}
	return &Store{
		keys:    map[string]*Key{},
		aliases: map[string]string{},
		region:  region,
		account: account,
		backend: backend,
	}
}

func (s *Store) Region() string  { return s.region }
func (s *Store) Account() string { return s.account }

func (s *Store) keyArn(keyID string) string {
	return fmt.Sprintf("arn:aws:kms:%s:%s:key/%s", s.region, s.account, keyID)
}

func (s *Store) aliasArn(name string) string {
	return fmt.Sprintf("arn:aws:kms:%s:%s:%s", s.region, s.account, name)
}

// Put inserts a key (used by seeding and CreateKey).
func (s *Store) Put(k *Key) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if k.Metadata.KeyID == "" {
		k.Metadata.KeyID = NewKeyID()
	}
	if k.Metadata.Arn == "" {
		k.Metadata.Arn = s.keyArn(k.Metadata.KeyID)
	}
	if k.Metadata.CreationDate == 0 {
		k.Metadata.CreationDate = float64(time.Now().Unix())
	}
	k.Metadata.Enabled = true
	if k.Metadata.Origin == "" {
		k.Metadata.Origin = "AWS_KMS"
	}
	k.Metadata.EncryptionAlgorithms = EncryptionAlgorithmsFor(k.Metadata.KeySpec)
	k.Metadata.SigningAlgorithms = SigningAlgorithmsFor(k.Metadata.KeySpec)
	s.keys[k.Metadata.KeyID] = k
	return s.backend.SaveKey(k)
}

func (s *Store) PutAlias(name, keyID string) error {
	if !strings.HasPrefix(name, "alias/") {
		return ErrInvalidKeyName
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.keys[keyID]; !ok {
		return ErrNotFound
	}
	if existing, ok := s.aliases[name]; ok && existing != keyID {
		return ErrAliasExists
	}
	s.aliases[name] = keyID
	return s.backend.SaveAliases(s.copyAliasesLocked())
}

func (s *Store) UpdateAlias(name, keyID string) error {
	if !strings.HasPrefix(name, "alias/") {
		return ErrInvalidKeyName
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.keys[keyID]; !ok {
		return ErrNotFound
	}
	if _, ok := s.aliases[name]; !ok {
		return ErrAliasNotFound
	}
	s.aliases[name] = keyID
	return s.backend.SaveAliases(s.copyAliasesLocked())
}

func (s *Store) DeleteAlias(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.aliases[name]; !ok {
		return ErrAliasNotFound
	}
	delete(s.aliases, name)
	return s.backend.SaveAliases(s.copyAliasesLocked())
}

// Resolve accepts any of: keyId, key ARN, alias name, alias ARN.
func (s *Store) Resolve(identifier string) (*Key, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.resolveLocked(identifier)
}

func (s *Store) resolveLocked(identifier string) (*Key, error) {
	if identifier == "" {
		return nil, ErrNotFound
	}
	// Strip ARN prefix if present.
	id := identifier
	if strings.HasPrefix(id, "arn:aws:kms:") {
		// arn:aws:kms:region:account:key/<uuid>  or  arn:...:alias/<name>
		idx := strings.Index(id, ":key/")
		if idx >= 0 {
			id = id[idx+len(":key/"):]
		} else if idx := strings.Index(id, ":alias/"); idx >= 0 {
			id = "alias/" + id[idx+len(":alias/"):]
		}
	}
	if strings.HasPrefix(id, "alias/") {
		keyID, ok := s.aliases[id]
		if !ok {
			return nil, ErrNotFound
		}
		k, ok := s.keys[keyID]
		if !ok {
			return nil, ErrNotFound
		}
		return k, nil
	}
	if k, ok := s.keys[id]; ok {
		return k, nil
	}
	return nil, ErrNotFound
}

func (s *Store) ListKeys() []*Key {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Key, 0, len(s.keys))
	for _, k := range s.keys {
		out = append(out, k)
	}
	return out
}

type AliasEntry struct {
	AliasName   string
	AliasArn    string
	TargetKeyID string
}

func (s *Store) ListAliases() []AliasEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]AliasEntry, 0, len(s.aliases))
	for name, keyID := range s.aliases {
		out = append(out, AliasEntry{
			AliasName:   name,
			AliasArn:    s.aliasArn(name),
			TargetKeyID: keyID,
		})
	}
	return out
}

func (s *Store) copyAliasesLocked() map[string]string {
	out := make(map[string]string, len(s.aliases))
	for k, v := range s.aliases {
		out[k] = v
	}
	return out
}

// LoadAliases is used by the backend on startup to restore alias mappings.
func (s *Store) LoadAliases(m map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range m {
		s.aliases[k] = v
	}
}
