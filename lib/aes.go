package lib

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
)

func encrypt(plaintext []byte, password []byte) (ciphertext []byte, err error) {
	h256 := sha256.New()
	h256.Write(password)
	aesKey := h256.Sum(nil)

	c, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("error making aes cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(c)
	if err != nil {
		return nil, fmt.Errorf("error making gcm cipher: %w", err)
	}

	ciphertext = make([]byte, gcm.NonceSize())
	_, err = rand.Read(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("error generating nonce: %w", err)
	}

	gcm.Seal(ciphertext, ciphertext, plaintext, nil)

	return ciphertext, nil
}

func decrypt(ciphertext []byte, password []byte) (plaintext []byte, err error) {
	h256 := sha256.New()
	h256.Write(password)
	aesKey := h256.Sum(nil)

	c, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("error generating aes key: %w", err)
	}

	gcm, err := cipher.NewGCM(c)
	if err != nil {
		return nil, fmt.Errorf("error making gcm cipher: %w", err)
	}
	nonce := ciphertext[0:gcm.NonceSize()]

	_, err = gcm.Open(plaintext, nonce, ciphertext[gcm.NonceSize():], nil)
	if err != nil {
		return nil, fmt.Errorf("error decrypting: %w", err)
	}

	return plaintext, nil
}
