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
