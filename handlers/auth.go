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
