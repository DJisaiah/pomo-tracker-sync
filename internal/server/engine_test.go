package server

import (
	"encoding/hex"
	"testing"

	"github.com/DJisaiah/pomotracker-sync/internal/config"
	"github.com/DJisaiah/pomotracker-sync/internal/db"
	"github.com/DJisaiah/pomotracker-sync/internal/testutil"
)

const aesMasterKey string = "3f95e5b5d9afad22315af3fc4e235dad552af788d143d057ce4da22e202f48a5"
const hashMasterKey string = "9f2c7a41e8b05d36a1c4f7e92b8d03a65c1e4f7b2a9d8036e5c1b4a7f2d90e83"

func TestEngineIntegration(t *testing.T) {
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
		test func(t *testing.T, sa *serverActions)
	}{}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.test(t, sa)

			if err := dbI.ClearTables(); err != nil {
				t.Fatalf("failed to clear tables for %s: %v", tt.name, err)
			}
		})
	}
}

// TODO
func TestregisterIntegration(t *testing.T, sa *serverActions) {
	tests := []struct {
		name           string
		initQuery      string
		registerConfig db.RegisterConfig
		wantErr        error
	}{}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
		})
	}
}

func TestloginIntegration(t *testing.T, sa *serverActions) {
	tests := []struct {
		name        string
		initQuery   string
		loginConfig db.LoginConfig
		wantErr     error
	}{
		{
			name: "Valid login with email 1",
		},
		{
			name: "Valid login with email 2",
		},
		{
			name: "Valid login with username 1",
		},
		{
			name: "Valid login with username 2",
		},
		{
			name: "Invalid login: wrong password",
		},
		{
			name: "Invalid login: non-existent user",
		},
		{
			name: "Invalid login: empty email and username",
		},
		{
			name: "Invalid login: empty password",
		},
		{
			name: "Invalid login: SQL injection 1",
		},
		{
			name: "Invalid login: SQL injection 2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
		})
	}
}
