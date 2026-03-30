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
