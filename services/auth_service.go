package services

import (
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/lnb/HRPAuth-Backend-Go/database"
	"github.com/lnb/HRPAuth-Backend-Go/models"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

type AuthService struct {
}

func NewAuthService() *AuthService {
	return &AuthService{}
}

type UserInfo struct {
	UUID     string
	Email    string
	Username string
	Password string
}

func (as *AuthService) VerifyCredentials(identifier, password string, allowUsernameLogin bool) *UserInfo {
	var user models.User
	var err error

	// 核心服务仅支持通过 Email 或 Username 登录，不再关联 Minecraft Profile Name
	err = database.DB.Unscoped().Where("email = ? OR username = ?", identifier, identifier).First(&user).Error

	if err != nil {
		return nil
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(password)); err != nil {
		return nil
	}

	// 如果账号之前标记了删除，登录成功则解除删除标记（恢复账号）
	if user.DeletedAt != nil {
		database.DB.Transaction(func(tx *gorm.DB) error {
			if err := tx.Model(&user).Update("deleted_at", nil).Error; err != nil {
				return err
			}
			return tx.Where("uid = ?", user.UID).Delete(&models.DeletedAccount{}).Error
		})
	}

	return &UserInfo{
		UUID:     user.UUID,
		Email:    user.Email,
		Username: user.Username,
		Password: user.Password,
	}
}

func (as *AuthService) deleteUserCascade(u models.User) error {
	return database.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("user_id = ?", u.UUID).Delete(&models.OAuth2AuthorizationCode{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_id = ?", u.UUID).Delete(&models.OAuth2AccessToken{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_id = ?", u.UUID).Delete(&models.OAuth2RefreshToken{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_id = ?", u.UUID).Delete(&models.WebAuthnCredential{}).Error; err != nil {
			return err
		}

		// 从已删除账号记录表中移除
		if err := tx.Where("uid = ?", u.UID).Delete(&models.DeletedAccount{}).Error; err != nil {
			return err
		}

		// 彻底删除用户记录
		if err := tx.Unscoped().Delete(&u).Error; err != nil {
			return err
		}

		return nil
	})
}

func formatCleanupDate(t *time.Time) string {
	if t == nil {
		return "nil"
	}
	return t.Format("2006-01-02")
}

// CleanupDeletedAccounts 彻底删除标记超过3天的账号及其关联数据。
func (as *AuthService) CleanupDeletedAccounts() int {
	cutoff := time.Now().Add(-3 * 24 * time.Hour)

	var candidates []models.User
	if err := database.DB.Unscoped().Where("deleted_at IS NOT NULL AND deleted_at < ?", cutoff).Find(&candidates).Error; err != nil {
		log.Printf("[account-cleanup] failed to query candidates: %v", err)
		return 0
	}

	deleted := 0
	for _, u := range candidates {
		if err := as.deleteUserCascade(u); err != nil {
			log.Printf("[account-cleanup] ERROR hard deleting uid=%d username=%s: %v", u.UID, u.Username, err)
			continue
		}
		deleted++
		log.Printf("[account-cleanup] - uid=%d username=%s (marked deleted at %s)",
			u.UID, u.Username, formatCleanupDate(u.DeletedAt),
		)
	}
	if len(candidates) > 0 {
		log.Printf("[account-cleanup] scanned %d candidates, hard deleted %d", len(candidates), deleted)
	}
	return deleted
}

func (as *AuthService) ChangeUsername(userUUID, newUsername string) error {
	return database.DB.Transaction(func(tx *gorm.DB) error {
		if err := lockAccountIdentityWrites(tx); err != nil {
			return err
		}
		var user models.User
		if err := findUserForIdentityWrite(tx, &user, "uuid = ?", userUUID); err != nil {
			return fmt.Errorf("user not found")
		}
		if user.Username == newUsername {
			return nil
		}
		var existing models.User
		if err := findUserForIdentityWrite(tx, &existing, "username = ? AND uuid != ?", newUsername, user.UUID); err == nil {
			return fmt.Errorf("username already exists")
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		return tx.Model(&user).Update("username", newUsername).Error
	})
}
