package lib

import (
	"bytes"
	"crypto/rand"
	"encoding/gob"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type Vault struct {
	locationOnDisk string
	passwords      map[string]string
}

func NewVault() *Vault {
	v := &Vault{
		passwords: make(map[string]string),
	}

	return v
}

func (v *Vault) SetLocationOnDisk(newLoc string) error {
	newLoc = strings.TrimSpace(newLoc)

	if newLoc == "" {
		return fmt.Errorf("cannot use empty value as vault location")
	}

	v.locationOnDisk = filepath.Clean(newLoc)
	return nil
}

func (v *Vault) GetLocationOnDisk() string {
	return v.locationOnDisk
}

func (v *Vault) GetPasswords() map[string]string {
	return v.passwords
}

func (v *Vault) SetPasswords(p map[string]string) {
	v.passwords = p
}

func (v *Vault) UpdatePassword(key string, newPass string) error {
	if newPass == "" {
		return fmt.Errorf("cannot store an empty value as a password")
	}

	_, ok := v.passwords[key]
	if !ok {
		return fmt.Errorf("key %s not found in vault", key)
	}

	v.passwords[key] = newPass

	return nil
}

func (v *Vault) SetPassword(key string, newPass string) error {
	if newPass == "" {
		return fmt.Errorf("cannot use empty value as password in new password")
	}

	if key == "" {
		return fmt.Errorf("cannot use empty value as key for new password")
	}

	v.passwords[key] = newPass
	return nil
}

func (v *Vault) Remove(key string) {
	delete(v.passwords, key)
}

func (v *Vault) Save(password string) error {
	//TODO: encryption
	f, err := os.Create(v.locationOnDisk)
	if err != nil {
		return fmt.Errorf("error opening file %s for write: %w", v.locationOnDisk, err)
	}
	defer f.Close()
	salt := make([]byte, 16)
	_, err = rand.Read(salt)
	if err != nil {
		return fmt.Errorf("error generating salt: %w", err)
	}

	var b bytes.Buffer

	enc := gob.NewEncoder(&b)
	enc.Encode(v.passwords)

	return nil
}
