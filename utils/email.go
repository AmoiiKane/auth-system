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
