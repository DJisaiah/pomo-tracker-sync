package db_test

import (
	"context"
	"testing"

	"github.com/DJisaiah/pomotracker-sync/internal/db"
	"github.com/DJisaiah/pomotracker-sync/internal/testutil"
)

const aesMasterKey string = "3f95e5b5d9afad22315af3fc4e235dad552af788d143d057ce4da22e202f48a5"
const hashMasterKey string = "9f2c7a41e8b05d36a1c4f7e92b8d03a65c1e4f7b2a9d8036e5c1b4a7f2d90e83"

func TestUsers(t *testing.T) {
	si, err := testutil.GetDBInstance()
	if err != nil {
		t.Fatalf("failed to get server instance: %v", err)
	}
	defer si.Terminate()

	dc, err := testutil.NewDummyCrypt(aesMasterKey, hashMasterKey)
	if err != nil {
		t.Fatalf("failed to create dummy crypt: %v", err)
	}

	tests := []struct {
		name string
		test func(t *testing.T, dbI *testutil.DBInstance, dc *testutil.DummyCrypt)
	}{
		{
			name: "Fetching Crypt by Username",
			test: TestfetchCryptByUsername,
		},
		{
			name: "Fetching Crypt by Email",
			test: TestfetchCryptByEmail,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { tt.test(t, &si, &dc) })
	}
}

func TestfetchCryptByEmail(t *testing.T, dbI *testutil.DBInstance, dc *testutil.DummyCrypt) {
	t.Cleanup(func() {
		if err := dbI.ClearTables(); err != nil {
			t.Fatalf("failed to clear tables for fetching crypt by email: %v", err)
		}
	})

	tests := []struct {
		name      string
		initQry   string
		login     db.LoginConfig
		fetchErr  bool
		verifyErr error
	}{
		{
			name:      "Valid fetch by email 1 (freakbob)",
			initQry:   testutil.UserFreakbob.InsertQuery,
			login:     testutil.UserFreakbob.LoginByEmail(),
			fetchErr:  false,
			verifyErr: nil,
		},
		{
			name:      "Valid fetch by email 2 (sevenkevins)",
			initQry:   testutil.UserSevenKevins.InsertQuery,
			login:     testutil.UserSevenKevins.LoginByEmail(),
			fetchErr:  false,
			verifyErr: nil,
		},
		{
			name:      "Valid fetch by email 3 (mayapomodoro)",
			initQry:   testutil.UserMaya.InsertQuery,
			login:     testutil.UserMaya.LoginByEmail(),
			fetchErr:  false,
			verifyErr: nil,
		},
		{
			name:      "Valid fetch by email 4 (dariuswrites)",
			initQry:   testutil.UserDarius.InsertQuery,
			login:     testutil.UserDarius.LoginByEmail(),
			fetchErr:  false,
			verifyErr: nil,
		},
		{
			name:    "No such email exists",
			initQry: "",
			login: db.LoginConfig{
				Email:      "nonexistent@gmail.com",
				Username:   "",
				Password:   "areallygoodpassword001",
				Student:    false,
				LeftHanded: false,
			},
			fetchErr:  true,
			verifyErr: nil,
		},
		{
			name:    "Empty email field",
			initQry: "",
			login: db.LoginConfig{
				Email:      "",
				Username:   "",
				Password:   "areallygoodpassword001",
				Student:    false,
				LeftHanded: false,
			},
			fetchErr:  true,
			verifyErr: nil,
		},
		{
			name:    "SQL injection",
			initQry: "",
			login: db.LoginConfig{
				Email:      testutil.UserFreakbob.Email + "' OR '1'='1",
				Username:   "",
				Password:   "areallygoodpassword001",
				Student:    false,
				LeftHanded: true,
			},
			fetchErr:  true,
			verifyErr: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := dbI.ClearTables(); err != nil {
				t.Fatalf("failed to clear tables before %s: %v", tt.name, err)
			}
			if tt.initQry != "" {
				if err := dbI.Queries.Exec(context.Background(), tt.initQry); err != nil {
					t.Fatalf("failed to insert test user for fetching crypt by email: %v", err)
				}
			}

			ac, err := dbI.Queries.FetchCryptByEmail(dc.GenerateEmailBlindIndex(tt.login.Email))
			if err != nil && tt.fetchErr {
			} else if err == nil && tt.fetchErr {
				t.Fatalf("expected error fetching crypt by email, but got none")
			} else if dc.VerifyCrypt(&ac, &tt.login) != tt.verifyErr {
				t.Fatalf("fetched crypt does not match expected values")
			}
		})
	}
}

func TestfetchCryptByUsername(t *testing.T, dbI *testutil.DBInstance, dc *testutil.DummyCrypt) {
	t.Cleanup(func() {
		if err := dbI.ClearTables(); err != nil {
			t.Fatalf("failed to clear tables for fetching crypt by username: %v", err)
		}
	})

	tests := []struct {
		name      string
		initQry   string
		login     db.LoginConfig
		email     string
		fetchErr  bool
		verifyErr error
	}{
		{
			name:      "Valid fetch by username 1 (freakbob)",
			initQry:   testutil.UserFreakbob.InsertQuery,
			login:     testutil.UserFreakbob.LoginByUsername(),
			email:     testutil.UserFreakbob.Email,
			fetchErr:  false,
			verifyErr: nil,
		},
		{
			name:      "Valid fetch by username 2 (sevenkevins)",
			initQry:   testutil.UserSevenKevins.InsertQuery,
			login:     testutil.UserSevenKevins.LoginByUsername(),
			email:     testutil.UserSevenKevins.Email,
			fetchErr:  false,
			verifyErr: nil,
		},
		{
			name:      "Valid fetch by username 3 (mayapomodoro)",
			initQry:   testutil.UserMaya.InsertQuery,
			login:     testutil.UserMaya.LoginByUsername(),
			email:     testutil.UserMaya.Email,
			fetchErr:  false,
			verifyErr: nil,
		},
		{
			name:      "Valid fetch by username 4 (dariuswrites)",
			initQry:   testutil.UserDarius.InsertQuery,
			login:     testutil.UserDarius.LoginByUsername(),
			email:     testutil.UserDarius.Email,
			fetchErr:  false,
			verifyErr: nil,
		},
		{
			name:    "No such user exists",
			initQry: "",
			login: db.LoginConfig{
				Email:      "",
				Username:   "nonexistent",
				Password:   "areallygoodpassword001",
				Student:    false,
				LeftHanded: false,
			},
			fetchErr:  true,
			verifyErr: nil,
		},
		{
			name:    "Empty username field",
			initQry: "",
			login: db.LoginConfig{
				Email:      "",
				Username:   "",
				Password:   "areallygoodpassword001",
				Student:    false,
				LeftHanded: false,
			},
			fetchErr:  true,
			verifyErr: nil,
		},
		{
			name:    "SQL injection",
			initQry: "",
			login: db.LoginConfig{
				Email:      "",
				Username:   testutil.UserFreakbob.Username + "' OR '1'='1",
				Password:   "areallygoodpassword001",
				Student:    false,
				LeftHanded: true,
			},
			fetchErr:  true,
			verifyErr: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := dbI.ClearTables(); err != nil {
				t.Fatalf("failed to clear tables before %s: %v", tt.name, err)
			}
			if tt.initQry != "" {
				if err := dbI.Queries.Exec(context.Background(), tt.initQry); err != nil {
					t.Fatalf("failed to insert test user for fetching crypt by username: %v", err)
				}
			}

			expected := tt.login
			expected.Email = tt.email
			ac, err := dbI.Queries.FetchCryptByUsername(tt.login.Username)
			if err != nil && tt.fetchErr {
			} else if err == nil && tt.fetchErr {
				t.Fatalf("expected error fetching crypt by username, but got none")
			} else if dc.VerifyCrypt(&ac, &expected) != tt.verifyErr {
				t.Fatalf("fetched crypt does not match expected values")
			}
		})
	}
}
