package models

import (
	"database/sql"
	"time"

	"github.com/AmoiiKane/auth-system/database"
)

type User struct {
	ID           uint64    `json:"id"`
	Email        string    `json:"email"`
	PasswordHash string    `json:"-"`
	IsVerified   bool      `json:"is_verified"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type Token struct {
	ID        uint64    `json:"id"`
	UserID    uint64    `json:"user_id"`
	TokenHash string    `json:"-"`
	Type      string    `json:"type"`
	ExpiresAt time.Time `json:"expires_at"`
	Used      bool      `json:"used"`
	CreatedAt time.Time `json:"created_at"`
}

func CreateUser(email, passwordHash string) (*User, error) {
	res, err := database.DB.Exec(`INSERT INTO users (email, password_hash) VALUES (?, ?)`, email, passwordHash)
	if err != nil { return nil, err }
	id, _ := res.LastInsertId()
	return GetUserByID(uint64(id))
}

func GetUserByEmail(email string) (*User, error) {
	u := &User{}
	err := database.DB.QueryRow(
		`SELECT id, email, password_hash, is_verified, created_at, updated_at FROM users WHERE email = ?`, email,
	).Scan(&u.ID, &u.Email, &u.PasswordHash, &u.IsVerified, &u.CreatedAt, &u.UpdatedAt)
	if err == sql.ErrNoRows { return nil, nil }
	return u, err
}

func GetUserByID(id uint64) (*User, error) {
	u := &User{}
	err := database.DB.QueryRow(
		`SELECT id, email, password_hash, is_verified, created_at, updated_at FROM users WHERE id = ?`, id,
	).Scan(&u.ID, &u.Email, &u.PasswordHash, &u.IsVerified, &u.CreatedAt, &u.UpdatedAt)
	if err == sql.ErrNoRows { return nil, nil }
	return u, err
}

func VerifyUser(id uint64) error {
	_, err := database.DB.Exec(`UPDATE users SET is_verified = TRUE WHERE id = ?`, id)
	return err
}

func CreateToken(userID uint64, tokenHash, tokenType string, expiresAt time.Time) error {
	_, err := database.DB.Exec(
		`INSERT INTO tokens (user_id, token_hash, type, expires_at) VALUES (?, ?, ?, ?)`,
		userID, tokenHash, tokenType, expiresAt,
	)
	return err
}

func GetToken(tokenHash, tokenType string) (*Token, error) {
	t := &Token{}
	err := database.DB.QueryRow(
		`SELECT id, user_id, token_hash, type, expires_at, used, created_at FROM tokens WHERE token_hash = ? AND type = ?`,
		tokenHash, tokenType,
	).Scan(&t.ID, &t.UserID, &t.TokenHash, &t.Type, &t.ExpiresAt, &t.Used, &t.CreatedAt)
	if err == sql.ErrNoRows { return nil, nil }
	return t, err
}

func UseToken(id uint64) error {
	_, err := database.DB.Exec(`UPDATE tokens SET used = TRUE WHERE id = ?`, id)
	return err
}

func DeleteUserTokens(userID uint64, tokenType string) error {
	_, err := database.DB.Exec(`DELETE FROM tokens WHERE user_id = ? AND type = ?`, userID, tokenType)
	return err
}

func CheckRateLimit(identifier, action string, maxAttempts int, windowMinutes int) (bool, error) {
	database.DB.Exec(`DELETE FROM rate_limits WHERE window_start < DATE_SUB(NOW(), INTERVAL ? MINUTE)`, windowMinutes)
	var attempts int
	err := database.DB.QueryRow(
		`SELECT attempts FROM rate_limits WHERE identifier = ? AND action = ?`, identifier, action,
	).Scan(&attempts)
	if err == sql.ErrNoRows {
		database.DB.Exec(`INSERT INTO rate_limits (identifier, action) VALUES (?, ?)`, identifier, action)
		return true, nil
	}
	if err != nil { return false, err }
	if attempts >= maxAttempts { return false, nil }
	database.DB.Exec(`UPDATE rate_limits SET attempts = attempts + 1 WHERE identifier = ? AND action = ?`, identifier, action)
	return true, nil
}
