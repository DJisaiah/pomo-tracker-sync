package testutil

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/DJisaiah/pomotracker-sync/internal/db"
)

type TestUser struct {
	UUID        string
	Username    string
	Email       string
	Password    string
	Student     bool
	LeftHanded  bool
	TokenHash   string // this is a SQL bytea hex literal, e.g. \x...
	InsertQuery string
}

func (u TestUser) RawTokenHash() string {
	return strings.TrimPrefix(u.TokenHash, `\x`)
}

func (u TestUser) TokenHashBytes() []byte {
	b, err := hex.DecodeString(u.RawTokenHash())
	if err != nil {
		panic(fmt.Sprintf("failed to decode token hash for user %s: %v", u.Username, err))
	}
	return b
}

// builds an INSERT statement for the sessions table for this user
func (u TestUser) InsertSession(expiresExpr string) string {
	return fmt.Sprintf(`
		INSERT INTO sessions(
			user_uuid,
			token_hash,
			expires_at
		)
		VALUES (
			'%s',
			'%s',
			%s
		);
	`, u.UUID, u.TokenHash, expiresExpr)
}

func (u TestUser) LoginConfig() db.LoginConfig {
	return db.LoginConfig{
		Email:      u.Email,
		Username:   u.Username,
		Password:   u.Password,
		Student:    u.Student,
		LeftHanded: u.LeftHanded,
	}
}

func (u TestUser) RegisterConfig() db.RegisterConfig {
	return db.RegisterConfig{
		Email:      u.Email,
		Username:   u.Username,
		Password:   u.Password,
		Student:    u.Student,
		LeftHanded: u.LeftHanded,
	}
}

func (u TestUser) LoginByEmail() db.LoginConfig {
	lc := u.LoginConfig()
	lc.Username = ""
	return lc
}

func (u TestUser) LoginByUsername() db.LoginConfig {
	lc := u.LoginConfig()
	lc.Email = ""
	return lc
}

func ToJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("failed to marshal test payload: %v", err))
	}
	return string(b)
}

var (
	// aesgcm nonce: 2b1a2212f5b7516a32640ce0
	UserSevenKevins = TestUser{
		UUID:       "01a25b6fdea4776c8cb630413b0af783",
		Username:   "sevenkevins",
		Email:      "sevenkevins@gmail.com",
		Password:   "shoutoutkevinmansoinspirational",
		Student:    false,
		LeftHanded: false,
		TokenHash:  `\x961da1892e8f30fd433ad6717d5b82b3eb79ea75a649d00e13705252f48d213f`,
		InsertQuery: `
			INSERT INTO users(
				user_uuid,
				username,
				encrypted_email,
				email_blind_index,
				password_hash,
				password_salt,
				student,
				left_handed
			)
			VALUES (
				'01a25b6fdea4776c8cb630413b0af783',
				'sevenkevins',
				'\x2b1a2212f5b7516a32640ce0519fdcfcc2c594dc44ea6331d1e45c28a9d48ed23eb61c119f22e18e89aee4b1512d928ec1',
				'\x3233386357b43e3ac10f43c96adc63293ef4bd37dc8bb9ecc303b486b99a3086',
				'\x961da1892e8f30fd433ad6717d5b82b3eb79ea75a649d00e13705252f48d213f',
				'\x2dda10cb2a0659325a44f0f786c00cdb',
				false,
				false
			);
		`,
	}

	// aesgcm nonce: 7cce198dec7a4a0ad25c52cf
	UserFreakbob = TestUser{
		UUID:       "01a2609260ef71c0bd5460396c0aa37b",
		Username:   "freakbob",
		Email:      "djisaiah_dev@hotmail.com",
		Password:   "areallygoodpassword001",
		Student:    true,
		LeftHanded: false,
		TokenHash:  `\x91c33f12ee61ef0f12322e2b304ddbf07bc4196d2c75956b8a7cfda7a4f2e907`,
		InsertQuery: `
			INSERT INTO users(
				user_uuid,
				username,
				encrypted_email,
				email_blind_index,
				password_hash,
				password_salt,
				student,
				left_handed
			)
			VALUES (
				'01a2609260ef71c0bd5460396c0aa37b',
				'freakbob',
				'\x7cce198dec7a4a0ad25c52cfdc552d48a09eacdb4cf72b5364faea37eb014cd83889c8cdc260913cef6fb494e70cd4ecdaf61fe9',
				'\x51a9e9d675545ba0ef31fa504b325f651e0a088e77ca30d5d38e01aae6edc9db',
				'\x91c33f12ee61ef0f12322e2b304ddbf07bc4196d2c75956b8a7cfda7a4f2e907',
				'\xed288b6dd9a2d95b592595531ab61101',
				true,
				false
			);
		`,
	}

	// aesgcm nonce: c5885b003ceb300d16912861
	UserMaya = TestUser{
		UUID:       "01a27596ddf07306bd41b5f682af0804",
		Username:   "mayapomodoro",
		Email:      "maya.lin@example.org",
		Password:   "correct-horse-battery-staple",
		Student:    false,
		LeftHanded: true,
		TokenHash:  `\x3e5eeaf3b01017d27b16daa519f040aee40661d525ac8d0df53379f93ed649c7`,
		InsertQuery: `
			INSERT INTO users(
				user_uuid,
				username,
				encrypted_email,
				email_blind_index,
				password_hash,
				password_salt,
				student,
				left_handed
			)
			VALUES (
				'01a27596ddf07306bd41b5f682af0804',
				'mayapomodoro',
				'\xc5885b003ceb300d169128618ab07056f1d51127cfbae6e582b641d921d7718b38a9446d785b8985ec752f4f882343bf',
				'\xacde88a0261d0f1dc3e968e12d2176ac551db1e3648180fa98a4466a61258f5f',
				'\x3e5eeaf3b01017d27b16daa519f040aee40661d525ac8d0df53379f93ed649c7',
				'\xca30a73eb4f3e34d05516a41bb22e005',
				false,
				true
			);
		`,
	}

	// aesgcm nonce: f280d6f89c375154b0bc40d1
	UserDarius = TestUser{
		UUID:       "01a27596ddf073079b45a32ba84f6b47",
		Username:   "dariuswrites",
		Email:      "darius_w+sync@outlook.com",
		Password:   "focus!sessions_2026#pomo",
		Student:    true,
		LeftHanded: true,
		TokenHash:  `\x1042a814ddbd92816020c88981894e74b3732f8acf6eec22fb194c48f69616f1`,
		InsertQuery: `
			INSERT INTO users(
				user_uuid,
				username,
				encrypted_email,
				email_blind_index,
				password_hash,
				password_salt,
				student,
				left_handed
			)
			VALUES (
				'01a27596ddf073079b45a32ba84f6b47',
				'dariuswrites',
				'\xf280d6f89c375154b0bc40d103e8306942129d26d8258cd1425bc4c221be69b65fb5026446e77d15be403f0165ed608d2bd738d49c',
				'\x7c682f42da2ff66db69c62fdde1f5b2614cbe901dfc4096a68408fe4b59234af',
				'\x1042a814ddbd92816020c88981894e74b3732f8acf6eec22fb194c48f69616f1',
				'\x14761402467a676176445982a58634be',
				true,
				true
			);
		`,
	}
)
