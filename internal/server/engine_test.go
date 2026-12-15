package server

import (
	"context"
	"encoding/hex"
	"log"
	"strings"
	"testing"

	"github.com/DJisaiah/pomotracker-sync/internal/config"
	"github.com/DJisaiah/pomotracker-sync/internal/db"
	"github.com/DJisaiah/pomotracker-sync/internal/testutil"
)

const aesMasterKey string = "3f95e5b5d9afad22315af3fc4e235dad552af788d143d057ce4da22e202f48a5"
const hashMasterKey string = "9f2c7a41e8b05d36a1c4f7e92b8d03a65c1e4f7b2a9d8036e5c1b4a7f2d90e83"

func TestEngineIntegration(t *testing.T) {
	log.Println("Starting engine integration tests...")
	dbI, err := testutil.GetDBInstance()
	if err != nil {
		t.Fatalf("Failed to get db instance for login integration test: %v", err)
	}
	defer dbI.Terminate()

	amk, err := hex.DecodeString(aesMasterKey)
	if err != nil {
		t.Fatalf("Failed to decode aes master key for login integration test: %v", err)
	}
	hmk, err := hex.DecodeString(hashMasterKey)
	if err != nil {
		t.Fatalf("Failed to decode hash master key for login integration test: %v", err)
	}

	sa, err := loadServerCrypt(&config.Config{
		DBurl:         dbI.DBurl,
		AESMasterKey:  amk,
		HMACMasterKey: hmk,
		Queries:       dbI.Queries,
	})
	if err != nil {
		t.Fatalf("Failed to load server crypt for engine integration tests: %v", err)
	}

	tests := []struct {
		name string
		test func(t *testing.T, sa *serverActions, dbI *testutil.DBInstance)
	}{
		{
			name: "Register Integration",
			test: TestregisterIntegration,
		},
		{
			name: "Login Integration",
			test: TestloginIntegration,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log.Printf("Running integration test: %s", tt.name)
			tt.test(t, sa, &dbI)

			if err := dbI.ClearTables(); err != nil {
				t.Fatalf("failed to clear tables for %s: %v", tt.name, err)
			}
		})
	}
}

// NOTE: this test does rely on a method (FetchCryptByRefreshToken) from the db package (which itself is tested)
func TestregisterIntegration(t *testing.T, sa *serverActions, dbI *testutil.DBInstance) {
	cryptUtil, err := testutil.NewDummyCrypt(aesMasterKey, hashMasterKey)
	if err != nil {
		t.Fatalf("failed to create dummy crypt for register integration test: %v", err)
	}

	tests := []struct {
		name           string
		initQuery      string
		registerConfig db.RegisterConfig
		wantErr        error
	}{
		{
			name:           "Valid register 1",
			registerConfig: testutil.UserDarius.RegisterConfig(),
			wantErr:        nil,
		},
		{
			name:           "Valid register 2",
			registerConfig: testutil.UserSevenKevins.RegisterConfig(),
			wantErr:        nil,
		},
		{
			name:           "Valid register 3",
			registerConfig: testutil.UserFreakbob.RegisterConfig(),
			wantErr:        nil,
		},
		{
			name:           "Valid register 4",
			registerConfig: testutil.UserMaya.RegisterConfig(),
			wantErr:        nil,
		},
		{
			name: "Invalid register: invalid email",
			registerConfig: db.RegisterConfig{
				Email:      "invalidemail",
				Username:   testutil.UserDarius.Username,
				Password:   testutil.UserDarius.Password,
				Student:    testutil.UserDarius.Student,
				LeftHanded: testutil.UserDarius.LeftHanded,
			},
			wantErr: db.ErrInvalidEmail,
		},
		{
			name: "Invalid register: invalid username",
			registerConfig: db.RegisterConfig{
				Email:      testutil.UserMaya.Email,
				Username:   "invalid username",
				Password:   testutil.UserMaya.Password,
				Student:    testutil.UserMaya.Student,
				LeftHanded: testutil.UserMaya.LeftHanded,
			},
			wantErr: db.ErrInvalidUsername,
		},
		{
			name: "Invalid register: invalid password",
			registerConfig: db.RegisterConfig{
				Email:      testutil.UserSevenKevins.Email,
				Username:   testutil.UserSevenKevins.Username,
				Password:   "short",
				Student:    testutil.UserSevenKevins.Student,
				LeftHanded: testutil.UserSevenKevins.LeftHanded,
			},
			wantErr: db.ErrInvalidPassword,
		},
		{
			name:      "Invalid register: duplicate email (same casing)",
			initQuery: testutil.UserDarius.InsertQuery,
			registerConfig: db.RegisterConfig{
				Email:      testutil.UserDarius.Email,
				Username:   testutil.UserMaya.Username,
				Password:   testutil.UserDarius.Password,
				Student:    testutil.UserDarius.Student,
				LeftHanded: testutil.UserDarius.LeftHanded,
			},
			wantErr: db.ErrFailedToRegister,
		},
		{
			name:      "Invalid register: duplicate email (different casing)",
			initQuery: testutil.UserDarius.InsertQuery,
			registerConfig: db.RegisterConfig{
				Email:      strings.ToUpper(testutil.UserDarius.Email),
				Username:   testutil.UserMaya.Username,
				Password:   testutil.UserDarius.Password,
				Student:    testutil.UserDarius.Student,
				LeftHanded: testutil.UserDarius.LeftHanded,
			},
			wantErr: db.ErrFailedToRegister,
		},
		{
			name:      "Invalid register: duplicate username (same casing)",
			initQuery: testutil.UserDarius.InsertQuery,
			registerConfig: db.RegisterConfig{
				Email:      testutil.UserMaya.Email,
				Username:   testutil.UserDarius.Username,
				Password:   testutil.UserDarius.Password,
				Student:    testutil.UserDarius.Student,
				LeftHanded: testutil.UserDarius.LeftHanded,
			},
			wantErr: db.ErrFailedToRegister,
		},
		{
			name:      "Invalid register: duplicate username (different casing)",
			initQuery: testutil.UserDarius.InsertQuery,
			registerConfig: db.RegisterConfig{
				Email:      testutil.UserMaya.Email,
				Username:   strings.ToUpper(testutil.UserDarius.Username),
				Password:   testutil.UserDarius.Password,
				Student:    testutil.UserDarius.Student,
				LeftHanded: testutil.UserDarius.LeftHanded,
			},
			wantErr: db.ErrFailedToRegister,
		},
		{
			name: "Invalid register: no email",
			registerConfig: db.RegisterConfig{
				Email:      "",
				Username:   testutil.UserDarius.Username,
				Password:   testutil.UserDarius.Password,
				Student:    testutil.UserDarius.Student,
				LeftHanded: testutil.UserDarius.LeftHanded,
			},
			wantErr: db.ErrInvalidEmail,
		},
		{
			name: "Invalid register: no username",
			registerConfig: db.RegisterConfig{
				Email:      testutil.UserDarius.Email,
				Username:   "",
				Password:   testutil.UserDarius.Password,
				Student:    testutil.UserDarius.Student,
				LeftHanded: testutil.UserDarius.LeftHanded,
			},
			wantErr: db.ErrInvalidUsername,
		},
		{
			name: "Invalid register: no password",
			registerConfig: db.RegisterConfig{
				Email:      testutil.UserDarius.Email,
				Username:   testutil.UserDarius.Username,
				Password:   "",
				Student:    testutil.UserDarius.Student,
				LeftHanded: testutil.UserDarius.LeftHanded,
			},
			wantErr: db.ErrInvalidPassword,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := dbI.ClearTables(); err != nil {
				t.Fatalf("failed to clear tables before %s: %v", tt.name, err)
			}
			if tt.initQuery != "" {
				if err := dbI.Queries.Exec(context.Background(), tt.initQuery); err != nil {
					t.Fatalf("failed to execute init query in register integration test for %s: %v", tt.name, err)
				}
			}

			hTkn, err := sa.registerUser(&tt.registerConfig)
			if err != tt.wantErr {
				t.Fatalf("registerUser() error = %v, wantErr = %v", err, tt.wantErr)
			} else if (err != nil) && (err == tt.wantErr) {
				return
			}

			ac, err := sa.queries.FetchCryptByRefreshToken(hTkn[:])
			if err != nil {
				t.Fatalf("failed to fetch crypt by refresh token after registration: %v", err)
			}

			if err = cryptUtil.VerifyCrypt(
				&ac,
				&db.LoginConfig{
					Email:      tt.registerConfig.Email,
					Password:   tt.registerConfig.Password,
					Student:    tt.registerConfig.Student,
					LeftHanded: tt.registerConfig.LeftHanded,
				},
			); (err != nil) || (tt.registerConfig.Username != ac.Username) {
				t.Fatalf("failed to verify crypt after registration: %v", err)
			}
		})
	}
}

func TestloginIntegration(t *testing.T, sa *serverActions, dbI *testutil.DBInstance) {
	wrongPassword := testutil.UserMaya.LoginByEmail()
	wrongPassword.Password = "areallygoodpassword001"

	emptyPassword := testutil.UserFreakbob.LoginByEmail()
	emptyPassword.Password = ""

	shortPassword := testutil.UserDarius.LoginByEmail()
	shortPassword.Password = "password1p2"

	longPassword := testutil.UserSevenKevins.LoginByEmail()
	longPassword.Password = strings.Repeat("a", 65)

	sqlInjectionEmail := testutil.UserMaya.LoginByEmail()
	sqlInjectionEmail.Email = testutil.UserMaya.Email + "' OR '1'='1"

	sqlInjectionUsername := testutil.UserDarius.LoginByUsername()
	sqlInjectionUsername.Username = testutil.UserDarius.Username + "' OR '1'='1"

	tests := []struct {
		name        string
		initQuery   string
		loginConfig db.LoginConfig
		wantErr     error
	}{
		{
			name:        "Valid login with email: refresh token valid longer than 24hrs",
			initQuery:   testutil.UserSevenKevins.InsertQuery + testutil.UserSevenKevins.InsertSession("NOW() + INTERVAL '25 hour'"),
			loginConfig: testutil.UserSevenKevins.LoginByEmail(),
			wantErr:     nil,
		},
		{
			name:        "Valid login with email: refresh token valid well over 24hrs",
			initQuery:   testutil.UserFreakbob.InsertQuery + testutil.UserFreakbob.InsertSession("NOW() + INTERVAL '2 days'"),
			loginConfig: testutil.UserFreakbob.LoginByEmail(),
			wantErr:     nil,
		},
		{
			name:        "Valid login with email: no refresh token available",
			initQuery:   testutil.UserMaya.InsertQuery,
			loginConfig: testutil.UserMaya.LoginByEmail(),
			wantErr:     nil,
		},
		{
			name:        "Valid login with email: all refresh tokens expired",
			initQuery:   testutil.UserDarius.InsertQuery + testutil.UserDarius.InsertSession("NOW() - INTERVAL '1 hour'"),
			loginConfig: testutil.UserDarius.LoginByEmail(),
			wantErr:     nil,
		},
		{
			name:        "Valid login with username: refresh token valid longer than 24hr",
			initQuery:   testutil.UserMaya.InsertQuery + testutil.UserMaya.InsertSession("NOW() + INTERVAL '2 days'"),
			loginConfig: testutil.UserMaya.LoginByUsername(),
			wantErr:     nil,
		},
		{
			name:        "Valid login with username: refresh token valid under 24hrs",
			initQuery:   testutil.UserDarius.InsertQuery + testutil.UserDarius.InsertSession("NOW() + INTERVAL '1 hour'"),
			loginConfig: testutil.UserDarius.LoginByUsername(),
			wantErr:     nil,
		},
		{
			name:        "Valid login with username: no refresh token available",
			initQuery:   testutil.UserSevenKevins.InsertQuery,
			loginConfig: testutil.UserSevenKevins.LoginByUsername(),
			wantErr:     nil,
		},
		{
			name:        "Valid login with username: all refresh tokens expired",
			initQuery:   testutil.UserFreakbob.InsertQuery + testutil.UserFreakbob.InsertSession("NOW() - INTERVAL '1 hour'"),
			loginConfig: testutil.UserFreakbob.LoginByUsername(),
			wantErr:     nil,
		},
		{
			name:        "Invalid login: wrong password",
			initQuery:   testutil.UserMaya.InsertQuery,
			loginConfig: wrongPassword,
			wantErr:     db.ErrInvalidLogin,
		},
		{
			name:      "Invalid login: non-existent user",
			initQuery: "",
			loginConfig: db.LoginConfig{
				Email:      "nonexistent@gmail.com",
				Username:   "nonexistent",
				Password:   "areallygoodpassword001",
				Student:    false,
				LeftHanded: false,
			},
			wantErr: db.ErrFailedToLogin,
		},
		{
			name:      "Invalid login: empty email and username",
			initQuery: "",
			loginConfig: db.LoginConfig{
				Email:      "",
				Username:   "",
				Password:   "areallygoodpassword001",
				Student:    false,
				LeftHanded: false,
			},
			wantErr: db.ErrInvalidUsername,
		},
		{
			name:        "Invalid login: empty password",
			initQuery:   "",
			loginConfig: emptyPassword,
			wantErr:     db.ErrInvalidPassword,
		},
		{
			name:        "Invalid login: password too short",
			initQuery:   "",
			loginConfig: shortPassword,
			wantErr:     db.ErrInvalidPassword,
		},
		{
			name:        "Invalid login: password too long",
			initQuery:   "",
			loginConfig: longPassword,
			wantErr:     db.ErrInvalidPassword,
		},
		{
			name:        "Invalid login: SQL injection 1",
			initQuery:   "",
			loginConfig: sqlInjectionEmail,
			wantErr:     db.ErrInvalidEmail,
		},
		{
			name:        "Invalid login: SQL injection 2",
			initQuery:   "",
			loginConfig: sqlInjectionUsername,
			wantErr:     db.ErrInvalidUsername,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := dbI.ClearTables(); err != nil {
				t.Fatalf("failed to clear tables before %s: %v", tt.name, err)
			}
			if tt.initQuery != "" {
				if err := dbI.Queries.Exec(context.Background(), tt.initQuery); err != nil {
					t.Fatalf("failed to execute init query in login integration test for %s: %v", tt.name, err)
				}
			}

			if _, err := sa.loginUser(&tt.loginConfig); err != tt.wantErr {
				t.Fatalf("loginUser() error = %v, wantErr = %v", err, tt.wantErr)
			}
		})
	}
}
