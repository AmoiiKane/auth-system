#!/bin/bash
# Run this inside your auth-system folder to create all source files

mkdir -p config database models handlers middleware utils

# ── config/config.go ──────────────────────────────────────────
cat > config/config.go << 'EOF'
package config

import (
	"log"
	"os"
	"strconv"
)

type Config struct {
	Port string
	DBHost     string
	DBPort     string
	DBUser     string
	DBPassword string
	DBName     string
	JWTSecret        string
	JWTExpireMinutes int
	RefreshExpireDays int
	SMTPHost     string
	SMTPPort     int
	SMTPUser     string
	SMTPPassword string
	SMTPFrom     string
	AppURL string
}

var App *Config

func Load() {
	jwtExpire, _ := strconv.Atoi(getEnv("JWT_EXPIRE_MINUTES", "15"))
	refreshExpire, _ := strconv.Atoi(getEnv("REFRESH_EXPIRE_DAYS", "7"))
	smtpPort, _ := strconv.Atoi(getEnv("SMTP_PORT", "587"))

	App = &Config{
		Port:              getEnv("PORT", "8080"),
		DBHost:            getEnv("DB_HOST", "localhost"),
		DBPort:            getEnv("DB_PORT", "3306"),
		DBUser:            getEnv("DB_USER", "authuser"),
		DBPassword:        mustEnv("DB_PASSWORD"),
		DBName:            getEnv("DB_NAME", "4M2A"),
		JWTSecret:         mustEnv("JWT_SECRET"),
		JWTExpireMinutes:  jwtExpire,
		RefreshExpireDays: refreshExpire,
		SMTPHost:          getEnv("SMTP_HOST", "smtp.gmail.com"),
		SMTPPort:          smtpPort,
		SMTPUser:          mustEnv("SMTP_USER"),
		SMTPPassword:      mustEnv("SMTP_PASSWORD"),
		SMTPFrom:          getEnv("SMTP_FROM", "noreply@amoiikane.dev"),
		AppURL:            getEnv("APP_URL", "http://localhost:8080"),
	}
	log.Println("✓ Config loaded")
}

func getEnv(key, fallback string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return fallback
}

func mustEnv(key string) string {
	val := os.Getenv(key)
	if val == "" {
		log.Fatalf("FATAL: environment variable %s is required but not set", key)
	}
	return val
}
EOF

# ── database/database.go ──────────────────────────────────────
cat > database/database.go << 'EOF'
package database

import (
	"database/sql"
	"fmt"
	"log"

	"github.com/AmoiiKane/auth-system/config"
	_ "github.com/go-sql-driver/mysql"
)

var DB *sql.DB

func Connect() {
	cfg := config.App
	dsn := fmt.Sprintf("%s:%s@tcp(%s:%s)/%s?parseTime=true&charset=utf8mb4",
		cfg.DBUser, cfg.DBPassword, cfg.DBHost, cfg.DBPort, cfg.DBName,
	)
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		log.Fatalf("FATAL: failed to open database: %v", err)
	}
	if err := db.Ping(); err != nil {
		log.Fatalf("FATAL: failed to ping database: %v", err)
	}
	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(5)
	DB = db
	log.Println("✓ Database connected")
	migrate()
}

func migrate() {
	queries := []string{
		`CREATE TABLE IF NOT EXISTS users (
			id            BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
			email         VARCHAR(255) NOT NULL UNIQUE,
			password_hash VARCHAR(255) NOT NULL,
			is_verified   BOOLEAN NOT NULL DEFAULT FALSE,
			created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
			INDEX idx_email (email)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS tokens (
			id         BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
			user_id    BIGINT UNSIGNED NOT NULL,
			token_hash VARCHAR(255) NOT NULL UNIQUE,
			type       ENUM('verification', 'refresh', 'password_reset') NOT NULL,
			expires_at DATETIME NOT NULL,
			used       BOOLEAN NOT NULL DEFAULT FALSE,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
			INDEX idx_token_hash (token_hash),
			INDEX idx_user_tokens (user_id, type)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS rate_limits (
			id         BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
			identifier VARCHAR(255) NOT NULL,
			action     VARCHAR(64) NOT NULL,
			attempts   INT NOT NULL DEFAULT 1,
			window_start DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE KEY uq_identifier_action (identifier, action),
			INDEX idx_window (window_start)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
	}
	for _, q := range queries {
		if _, err := DB.Exec(q); err != nil {
			log.Fatalf("FATAL: migration failed: %v", err)
		}
	}
	log.Println("✓ Database migrated")
}
EOF

# ── models/user.go ────────────────────────────────────────────
cat > models/user.go << 'EOF'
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
EOF

# ── utils/crypto.go ───────────────────────────────────────────
cat > utils/crypto.go << 'EOF'
package utils

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"

	"golang.org/x/crypto/bcrypt"
)

const bcryptCost = 12

func HashPassword(password string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	return string(bytes), err
}

func CheckPassword(password, hash string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

func GenerateSecureToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil { return "", err }
	return hex.EncodeToString(b), nil
}

func HashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}
EOF

# ── utils/jwt.go ──────────────────────────────────────────────
cat > utils/jwt.go << 'EOF'
package utils

import (
	"errors"
	"time"

	"github.com/AmoiiKane/auth-system/config"
	"github.com/golang-jwt/jwt/v5"
)

type Claims struct {
	UserID uint64 `json:"user_id"`
	Email  string `json:"email"`
	jwt.RegisteredClaims
}

func GenerateAccessToken(userID uint64, email string) (string, error) {
	claims := Claims{
		UserID: userID,
		Email:  email,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Duration(config.App.JWTExpireMinutes) * time.Minute)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Issuer:    "auth-system",
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(config.App.JWTSecret))
}

func ValidateAccessToken(tokenStr string) (*Claims, error) {
	token, err := jwt.ParseWithClaims(tokenStr, &Claims{}, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return []byte(config.App.JWTSecret), nil
	})
	if err != nil || !token.Valid { return nil, errors.New("invalid or expired token") }
	claims, ok := token.Claims.(*Claims)
	if !ok { return nil, errors.New("invalid token claims") }
	return claims, nil
}
EOF

# ── utils/email.go ────────────────────────────────────────────
cat > utils/email.go << 'EOF'
package utils

import (
	"fmt"
	"net/smtp"

	"github.com/AmoiiKane/auth-system/config"
)

func SendVerificationEmail(toEmail, token string) error {
	cfg := config.App
	verifyURL := fmt.Sprintf("%s/auth/verify/%s", cfg.AppURL, token)
	subject := "Verify your email address"
	body := fmt.Sprintf("Hello,\n\nPlease verify your email:\n\n%s\n\nThis link expires in 24 hours.\n\n— auth-system", verifyURL)
	return sendEmail(cfg, toEmail, subject, body)
}

func SendPasswordResetEmail(toEmail, token string) error {
	cfg := config.App
	resetURL := fmt.Sprintf("%s/auth/reset-password/%s", cfg.AppURL, token)
	subject := "Reset your password"
	body := fmt.Sprintf("Hello,\n\nReset your password:\n\n%s\n\nThis link expires in 1 hour.\n\n— auth-system", resetURL)
	return sendEmail(cfg, toEmail, subject, body)
}

func sendEmail(cfg *config.Config, to, subject, body string) error {
	auth := smtp.PlainAuth("", cfg.SMTPUser, cfg.SMTPPassword, cfg.SMTPHost)
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s",
		cfg.SMTPFrom, to, subject, body)
	addr := fmt.Sprintf("%s:%d", cfg.SMTPHost, cfg.SMTPPort)
	return smtp.SendMail(addr, auth, cfg.SMTPFrom, []string{to}, []byte(msg))
}
EOF

# ── middleware/auth.go ────────────────────────────────────────
cat > middleware/auth.go << 'EOF'
package middleware

import (
	"net/http"
	"strings"

	"github.com/AmoiiKane/auth-system/utils"
	"github.com/gin-gonic/gin"
)

func AuthRequired() gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "authorization header required"})
			c.Abort()
			return
		}
		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid authorization format"})
			c.Abort()
			return
		}
		claims, err := utils.ValidateAccessToken(parts[1])
		if err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired token"})
			c.Abort()
			return
		}
		c.Set("user_id", claims.UserID)
		c.Set("email", claims.Email)
		c.Next()
	}
}
EOF

# ── handlers/auth.go ──────────────────────────────────────────
cat > handlers/auth.go << 'EOF'
package handlers

import (
	"net/http"
	"strings"
	"time"

	"github.com/AmoiiKane/auth-system/config"
	"github.com/AmoiiKane/auth-system/models"
	"github.com/AmoiiKane/auth-system/utils"
	"github.com/gin-gonic/gin"
)

type RegisterRequest struct {
	Email    string `json:"email"    binding:"required,email"`
	Password string `json:"password" binding:"required,min=8"`
}

func Register(c *gin.Context) {
	var req RegisterRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	allowed, _ := models.CheckRateLimit(c.ClientIP(), "register", 5, 15)
	if !allowed {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many attempts, try again later"})
		return
	}
	existing, err := models.GetUserByEmail(req.Email)
	if err != nil { c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"}); return }
	if existing != nil {
		c.JSON(http.StatusOK, gin.H{"message": "if this email is not registered, a verification link has been sent"})
		return
	}
	hash, err := utils.HashPassword(req.Password)
	if err != nil { c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"}); return }
	user, err := models.CreateUser(req.Email, hash)
	if err != nil { c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"}); return }
	token, err := utils.GenerateSecureToken()
	if err != nil { c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"}); return }
	if err := models.CreateToken(user.ID, utils.HashToken(token), "verification", time.Now().Add(24*time.Hour)); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"}); return
	}
	if err := utils.SendVerificationEmail(user.Email, token); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to send verification email"}); return
	}
	c.JSON(http.StatusCreated, gin.H{"message": "registration successful, please check your email"})
}

func VerifyEmail(c *gin.Context) {
	rawToken := c.Param("token")
	if rawToken == "" { c.JSON(http.StatusBadRequest, gin.H{"error": "token required"}); return }
	t, err := models.GetToken(utils.HashToken(rawToken), "verification")
	if err != nil || t == nil { c.JSON(http.StatusBadRequest, gin.H{"error": "invalid or expired link"}); return }
	if t.Used || time.Now().After(t.ExpiresAt) { c.JSON(http.StatusBadRequest, gin.H{"error": "link expired or already used"}); return }
	if err := models.VerifyUser(t.UserID); err != nil { c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"}); return }
	models.UseToken(t.ID)
	c.JSON(http.StatusOK, gin.H{"message": "email verified, you can now log in"})
}

type LoginRequest struct {
	Email    string `json:"email"    binding:"required,email"`
	Password string `json:"password" binding:"required"`
}

func Login(c *gin.Context) {
	var req LoginRequest
	if err := c.ShouldBindJSON(&req); err != nil { c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()}); return }
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	allowed, _ := models.CheckRateLimit(c.ClientIP(), "login", 10, 15)
	if !allowed { c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many login attempts"}); return }
	user, err := models.GetUserByEmail(req.Email)
	if err != nil { c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"}); return }
	if user == nil || !utils.CheckPassword(req.Password, user.PasswordHash) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid email or password"}); return
	}
	if !user.IsVerified { c.JSON(http.StatusForbidden, gin.H{"error": "please verify your email first"}); return }
	accessToken, _ := utils.GenerateAccessToken(user.ID, user.Email)
	refreshToken, _ := utils.GenerateSecureToken()
	models.DeleteUserTokens(user.ID, "refresh")
	models.CreateToken(user.ID, utils.HashToken(refreshToken), "refresh", time.Now().AddDate(0, 0, config.App.RefreshExpireDays))
	c.JSON(http.StatusOK, gin.H{"access_token": accessToken, "refresh_token": refreshToken, "token_type": "Bearer", "expires_in": config.App.JWTExpireMinutes * 60})
}

type RefreshRequest struct {
	RefreshToken string `json:"refresh_token" binding:"required"`
}

func RefreshToken(c *gin.Context) {
	var req RefreshRequest
	if err := c.ShouldBindJSON(&req); err != nil { c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()}); return }
	t, err := models.GetToken(utils.HashToken(req.RefreshToken), "refresh")
	if err != nil || t == nil || t.Used || time.Now().After(t.ExpiresAt) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired refresh token"}); return
	}
	user, err := models.GetUserByID(t.UserID)
	if err != nil || user == nil { c.JSON(http.StatusUnauthorized, gin.H{"error": "user not found"}); return }
	models.UseToken(t.ID)
	newAccess, _ := utils.GenerateAccessToken(user.ID, user.Email)
	newRefresh, _ := utils.GenerateSecureToken()
	models.CreateToken(user.ID, utils.HashToken(newRefresh), "refresh", time.Now().AddDate(0, 0, config.App.RefreshExpireDays))
	c.JSON(http.StatusOK, gin.H{"access_token": newAccess, "refresh_token": newRefresh, "token_type": "Bearer", "expires_in": config.App.JWTExpireMinutes * 60})
}

func Logout(c *gin.Context) {
	var req RefreshRequest
	if err := c.ShouldBindJSON(&req); err != nil { c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()}); return }
	t, err := models.GetToken(utils.HashToken(req.RefreshToken), "refresh")
	if err == nil && t != nil { models.UseToken(t.ID) }
	c.JSON(http.StatusOK, gin.H{"message": "logged out successfully"})
}
EOF

# ── handlers/user.go ──────────────────────────────────────────
cat > handlers/user.go << 'EOF'
package handlers

import (
	"net/http"

	"github.com/AmoiiKane/auth-system/models"
	"github.com/gin-gonic/gin"
)

func GetMe(c *gin.Context) {
	userID, _ := c.Get("user_id")
	user, err := models.GetUserByID(userID.(uint64))
	if err != nil || user == nil { c.JSON(http.StatusNotFound, gin.H{"error": "user not found"}); return }
	c.JSON(http.StatusOK, gin.H{"id": user.ID, "email": user.Email, "is_verified": user.IsVerified, "created_at": user.CreatedAt})
}
EOF

# ── main.go ───────────────────────────────────────────────────
cat > main.go << 'EOF'
package main

import (
	"log"
	"os"

	"github.com/AmoiiKane/auth-system/config"
	"github.com/AmoiiKane/auth-system/database"
	"github.com/AmoiiKane/auth-system/handlers"
	"github.com/AmoiiKane/auth-system/middleware"
	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
)

func main() {
	loadEnv(".env")
	config.Load()
	database.Connect()

	if os.Getenv("GIN_MODE") == "release" {
		gin.SetMode(gin.ReleaseMode)
	}

	r := gin.Default()
	r.Use(cors.New(cors.Config{
		AllowOrigins:     []string{"http://localhost:3000"},
		AllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowHeaders:     []string{"Origin", "Content-Type", "Authorization"},
		AllowCredentials: true,
	}))

	auth := r.Group("/auth")
	{
		auth.POST("/register",     handlers.Register)
		auth.GET("/verify/:token", handlers.VerifyEmail)
		auth.POST("/login",        handlers.Login)
		auth.POST("/refresh",      handlers.RefreshToken)
		auth.POST("/logout",       handlers.Logout)
	}

	api := r.Group("/user")
	api.Use(middleware.AuthRequired())
	{
		api.GET("/me", handlers.GetMe)
	}

	r.GET("/health", func(c *gin.Context) { c.JSON(200, gin.H{"status": "ok"}) })

	log.Printf("🚀 Server running on :%s\n", config.App.Port)
	if err := r.Run(":" + config.App.Port); err != nil {
		log.Fatalf("FATAL: %v", err)
	}
}

func loadEnv(filename string) {
	data, err := os.ReadFile(filename)
	if err != nil { return }
	for _, line := range splitLines(string(data)) {
		if len(line) == 0 || line[0] == '#' { continue }
		for i, ch := range line {
			if ch == '=' {
				key := line[:i]
				val := line[i+1:]
				if os.Getenv(key) == "" { os.Setenv(key, val) }
				break
			}
		}
	}
}

func splitLines(s string) []string {
	var lines []string
	start := 0
	for i, ch := range s {
		if ch == '\n' { lines = append(lines, s[start:i]); start = i + 1 }
	}
	if start < len(s) { lines = append(lines, s[start:]) }
	return lines
}
EOF

# ── .env.example ─────────────────────────────────────────────
cat > .env.example << 'EOF'
PORT=8080
APP_URL=http://localhost:8080
DB_HOST=localhost
DB_PORT=3306
DB_USER=authuser
DB_PASSWORD=your_db_password_here
DB_NAME=4M2A
JWT_SECRET=your_jwt_secret_here
JWT_EXPIRE_MINUTES=15
REFRESH_EXPIRE_DAYS=7
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your_gmail@gmail.com
SMTP_PASSWORD=your_gmail_app_password
SMTP_FROM=your_gmail@gmail.com
EOF

# ── .gitignore ────────────────────────────────────────────────
cat > .gitignore << 'EOF'
.env
*.exe
auth-system
/bin/
EOF

echo "✓ All files created successfully!"
