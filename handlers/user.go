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
