package testutil

import "github.com/DJisaiah/pomotracker-sync/internal/db"

type StubUserStore struct {
	AuthCryptResult db.AuthCrypt
	ErrResult       error
}

func (s *StubUserStore) AddUser(username string, ac *db.AuthCrypt) error {
	return s.ErrResult
}

func (s *StubUserStore) FetchCryptByEmail(eBI []byte) (db.AuthCrypt, error) {
	return s.AuthCryptResult, s.ErrResult
}

func (s *StubUserStore) UpdateRefreshToken(ac *db.AuthCrypt, as *db.AuthSuccess) error {
	return nil //todo
}

func (s *StubUserStore) FetchCryptByUsername(u string) (db.AuthCrypt, error) {
	return s.AuthCryptResult, s.ErrResult
}

func (q *StubUserStore) FetchCryptByRefreshToken(rt []byte) (db.AuthCrypt, error) {
	return db.AuthCrypt{}, nil
}
