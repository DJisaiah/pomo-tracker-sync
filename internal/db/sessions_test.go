package db_test

import (
	"context"
	"testing"

	"github.com/DJisaiah/pomotracker-sync/internal/db"
	"github.com/DJisaiah/pomotracker-sync/internal/testutil"
)

func TestSessions(t *testing.T) {
	si, err := testutil.GetDBInstance()
	if err != nil {
		t.Fatalf("failed to get server instance: %v", err)
	}
	defer si.Terminate()

	dc, err := testutil.NewDummyCrypt(testutil.ExampleAESMasterKey, testutil.ExampleHashMasterKey)
	if err != nil {
		t.Fatalf("failed to create dummy crypt: %v", err)
	}

	tests := []struct {
		name string
		test func(t *testing.T, dbI *testutil.DBInstance, dc *testutil.DummyCrypt)
	}{
		{
			name: "Fetch Crypt By Refresh Token",
			test: TestfetchCryptByRefreshToken,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { tt.test(t, &si, &dc) })
	}
}

func TestfetchCryptByRefreshToken(t *testing.T, dbI *testutil.DBInstance, dc *testutil.DummyCrypt) {
	t.Cleanup(func() {
		if err := dbI.ClearTables(); err != nil {
			t.Fatalf("failed to clear tables for fetching crypt by refresh token: %v", err)
		}
	})

	tests := []struct {
		name         string
		initQry      string
		login        db.LoginConfig
		refreshToken []byte
		fetchErr     bool
		verifyErr    error
	}{
		{
			name:         "Valid fetch by refresh token 1 (freakbob)",
			initQry:      testutil.UserFreakbob.InsertQuery + testutil.UserFreakbob.InsertSession("NOW() + INTERVAL '1 hour'"),
			login:        testutil.UserFreakbob.LoginByEmail(),
			fetchErr:     false,
			refreshToken: testutil.UserFreakbob.TokenHashBytes(),
			verifyErr:    nil,
		},
		{
			name:         "Valid fetch by refresh token 2 (sevenkevins)",
			initQry:      testutil.UserSevenKevins.InsertQuery + testutil.UserSevenKevins.InsertSession("NOW() + INTERVAL '1 hour'"),
			login:        testutil.UserSevenKevins.LoginByEmail(),
			fetchErr:     false,
			refreshToken: testutil.UserSevenKevins.TokenHashBytes(),
			verifyErr:    nil,
		},
		{
			name:         "Valid fetch by refresh token 3 (mayapomodoro)",
			initQry:      testutil.UserMaya.InsertQuery + testutil.UserMaya.InsertSession("NOW() + INTERVAL '2 days'"),
			login:        testutil.UserMaya.LoginByEmail(),
			fetchErr:     false,
			refreshToken: testutil.UserMaya.TokenHashBytes(),
			verifyErr:    nil,
		},
		{
			name:         "Valid fetch by refresh token 4 (dariuswrites)",
			initQry:      testutil.UserDarius.InsertQuery + testutil.UserDarius.InsertSession("NOW() + INTERVAL '2 days'"),
			login:        testutil.UserDarius.LoginByEmail(),
			fetchErr:     false,
			refreshToken: testutil.UserDarius.TokenHashBytes(),
			verifyErr:    nil,
		},
		{
			name:         "No such token exists / Empty token field",
			initQry:      "",
			fetchErr:     true,
			refreshToken: make([]byte, 32),
			verifyErr:    nil,
		},
		{
			name:         "SQL injection",
			initQry:      testutil.UserFreakbob.InsertQuery + testutil.UserFreakbob.InsertSession("NOW() + INTERVAL '1 hour'"),
			fetchErr:     true,
			refreshToken: []byte("' OR '1'='1"),
			verifyErr:    nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := dbI.ClearTables(); err != nil {
				t.Fatalf("failed to clear tables before %s: %v", tt.name, err)
			}
			if tt.initQry != "" {
				if err := dbI.Queries.Exec(context.Background(), tt.initQry); err != nil {
					t.Fatalf("failed to insert test user for fetching crypt by refresh token: %v", err)
				}
			}

			ac, err := dbI.Queries.FetchCryptByRefreshToken(tt.refreshToken)
			if err != nil && tt.fetchErr {
			} else if err == nil && tt.fetchErr {
				t.Fatalf("expected error fetching crypt by refresh token, but got none")
			} else if err := dc.VerifyCrypt(&ac, &tt.login); err != tt.verifyErr {
				t.Fatalf("fetched crypt does not match expected values: %v", err)
			}
		})
	}
}
