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
