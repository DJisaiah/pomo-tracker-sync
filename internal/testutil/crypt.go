package testutil

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"log"

	"github.com/DJisaiah/pomotracker-sync/internal/db"
	"github.com/google/uuid"
	"golang.org/x/crypto/argon2"
)

var (
	ErrUsernameMismatch        = errors.New("Username mismatch")
	ErrLeftHandedMismatch      = errors.New("Left handed mismatch")
	ErrStudentMismatch         = errors.New("Student mismatch")
	ErrEncryptedEmailTooShort  = errors.New("Encrypted email blob is too short")
	ErrDecryptedEmailMismatch  = errors.New("Decrypted email does not match provided email")
	ErrEmailBlindIndexMismatch = errors.New("Email blind index does not match provided email")
	ErrPasswordMismatch        = errors.New("Password hash does not match the provided password")
	ErrInvalidUUID             = errors.New("UUID is not valid")
)

// Example master keys for tests only.
const (
	ExampleAESMasterKey  = "3f95e5b5d9afad22315af3fc4e235dad552af788d143d057ce4da22e202f48a5"
	ExampleHashMasterKey = "9f2c7a41e8b05d36a1c4f7e92b8d03a65c1e4f7b2a9d8036e5c1b4a7f2d90e83"
)

func ExampleAESMasterKeyBytes() []byte {
	b, err := hex.DecodeString(ExampleAESMasterKey)
	if err != nil {
		panic(fmt.Sprintf("failed to decode example AES master key: %v", err))
	}
	return b
}

func ExampleHashMasterKeyBytes() []byte {
	b, err := hex.DecodeString(ExampleHashMasterKey)
	if err != nil {
		panic(fmt.Sprintf("failed to decode example hash master key: %v", err))
	}
	return b
}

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

func (dc *DummyCrypt) GenerateEmailBlindIndex(e string) []byte {
	return dc.HMAC.generate(e)
}

func (dc *DummyCrypt) verifyPassword(password string, hash, salt []byte) error {
	pH := argon2.IDKey([]byte(password), salt, 3, 64*1024, 4, 32)
	if !bytes.Equal(pH, hash) {
		return ErrPasswordMismatch
	}
	return nil
}

func (dc *DummyCrypt) verifyEmail(id uuid.UUID, email string, encryptedEmail, blindIndex []byte) error {
	if len(encryptedEmail) < minBlobSize {
		return ErrEncryptedEmailTooShort
	}

	plaintext, err := dc.AESGCM.Open(nil, encryptedEmail[0:aesgcmNonceSize], encryptedEmail[aesgcmNonceSize:], id[:])
	if err != nil {
		log.Println("Error decrypting email in email verification:", err)
		return err
	}

	hmacEmail := dc.HMAC.generate(email)
	if hmacVerify := bytes.Equal(hmacEmail, blindIndex); !hmacVerify {
		return ErrEmailBlindIndexMismatch
	}

	if decryptVerify := string(plaintext) == email; !decryptVerify {
		return ErrDecryptedEmailMismatch
	}

	return nil
}

func (dc *DummyCrypt) verifyUUID(id uuid.UUID) error {
	if id == uuid.Nil || id.Version() != 7 || id.Variant() != uuid.RFC4122 {
		log.Println("Invalid UUID in verification")
		return ErrInvalidUUID
	}
	return nil
}

func (dc *DummyCrypt) VerifyCrypt(ac *db.AuthCrypt, lc *db.LoginConfig) error {
	if lc.LeftHanded != ac.LeftHanded {
		return ErrLeftHandedMismatch
	} else if lc.Student != ac.Student {
		return ErrStudentMismatch
	} else if lc.Username != "" && (lc.Username != ac.Username) {
		return ErrUsernameMismatch
	} else if err := dc.verifyEmail(ac.UUID, lc.Email, ac.EmailCipherTextBlob, ac.EmailBlindIndex); err != nil {
		return err
	} else if err := dc.verifyPassword(lc.Password, ac.PasswordHash, ac.PasswordSalt); err != nil {
		return err
	} else if err := dc.verifyUUID(ac.UUID); err != nil {
		return err
	}

	return nil
}
