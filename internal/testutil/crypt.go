package testutil

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"log"

	"github.com/DJisaiah/pomotracker-sync/internal/db"
	"github.com/google/uuid"
	"golang.org/x/crypto/argon2"
)

const (
	aesgcmNonceSize = 12
	aesgcmAuthTag   = 16
	minBlobSize     = aesgcmNonceSize + aesgcmAuthTag
)

type HMACCipher struct {
	key []byte
	c   hash.Hash
}

type DummyCrypt struct {
	AESMasterKey  []byte
	HashMasterKey []byte
	AESGCM        cipher.AEAD
	HMAC          *HMACCipher
}

func (hmC *HMACCipher) generate(s string) []byte {
	hmC.c.Reset()
	hmC.c.Write([]byte(s))
	return hmC.c.Sum(nil)
}

func NewDummyCrypt(aesMasterKey, hashMasterKey string) (DummyCrypt, error) {
	aK, err := hex.DecodeString(aesMasterKey)
	if err != nil {
		log.Println("Error decoding AES master key")
		return DummyCrypt{}, err
	}
	hK, err := hex.DecodeString(hashMasterKey)
	if err != nil {
		log.Println("Error decoding HMAC master key")
		return DummyCrypt{}, err
	}

	aesC, err := aes.NewCipher(aK)
	if err != nil {
		log.Println("Error creating AES cipher")
		return DummyCrypt{}, err
	}
	aesGCMc, err := cipher.NewGCM(aesC)
	if err != nil {
		log.Println("Error creating AES-GCM cipher")
		return DummyCrypt{}, err
	}

	hc := hmac.New(sha256.New, hK)

	return DummyCrypt{
		AESMasterKey:  aK,
		HashMasterKey: hK,
		AESGCM:        aesGCMc,
		HMAC:          &HMACCipher{hK, hc},
	}, nil
}

func (dc *DummyCrypt) verifyPassword(password string, hash, salt []byte) bool {
	pH := argon2.IDKey([]byte(password), salt, 3, 64*1024, 4, 32)
	return bytes.Equal(pH, hash)
}

func (dc *DummyCrypt) verifyEmail(id uuid.UUID, email string, encryptedEmail, blindIndex []byte) bool {
	if len(encryptedEmail) < minBlobSize {
		return false
	}
	plaintext, err := dc.AESGCM.Open(nil, encryptedEmail[0:aesgcmNonceSize], encryptedEmail[aesgcmNonceSize:], id[:])
	if err != nil {
		log.Println("Error decrypting email in email verification:", err)
		return false
	}
	log.Printf("Decrypted email: %s", string(plaintext))
	log.Printf("email is: %s", email)
	return bytes.Equal(dc.HMAC.generate(email), blindIndex) && string(plaintext) == email
}

func (dc *DummyCrypt) VerifyCrypt(ac *db.AuthCrypt, lc *db.LoginConfig) bool {
	if (lc.LeftHanded != ac.LeftHanded) || (lc.Student != ac.Student) {
		return false
	} else if lc.Email != "" && !dc.verifyEmail(ac.UUID, lc.Email, ac.EmailCipherTextBlob, ac.EmailBlindIndex) {
		return false
	} else if !dc.verifyPassword(lc.Password, ac.PasswordHash, ac.PasswordSalt) {
		return false
	}

	return true
}
