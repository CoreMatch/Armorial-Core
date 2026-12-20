package services

import (
	"errors"
	"time"

	"github.com/lnb/HRPAuth-Backend-Go/models"
	"github.com/lnb/HRPAuth-Backend-Go/utils"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// lockAccountIdentityWrites serializes changes to the legacy account identity
// columns across Core replicas without imposing uniqueness on historical rows.
func lockAccountIdentityWrites(tx *gorm.DB) error {
	var lock struct{ ID uint8 }
	return tx.Table("core_account_identity_write_lock").
		Clauses(clause.Locking{Strength: "UPDATE"}).
		Where("id = ?", 1).Take(&lock).Error
}

func findUserForIdentityWrite(tx *gorm.DB, destination *models.User, predicate string, args ...any) error {
	return tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where(predicate, args...).First(destination).Error
}

func insertAccount(tx *gorm.DB, user *models.User) error {
	var last models.User
	err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("uid").Order("uid DESC").Take(&last).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	user.UID = last.UID + 1
	user.UUID = utils.GenerateUnsignedUUID()
	if len(user.UUID) != 32 {
		return errors.New("failed to generate user UUID")
	}
	return tx.Create(user).Error
}

// CreateLocalAccount uses the caller's transaction so an external association
// and the new Core account can commit together.
func CreateLocalAccount(tx *gorm.DB, email, username, passwordHash, ip string) (models.User, error) {
	if err := lockAccountIdentityWrites(tx); err != nil {
		return models.User{}, err
	}
	var existing models.User
	if err := findUserForIdentityWrite(tx, &existing, "email = ?", email); err == nil {
		return models.User{}, ErrEmailAlreadyRegistered
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return models.User{}, err
	}
	if err := findUserForIdentityWrite(tx, &existing, "username = ?", username); err == nil {
		return models.User{}, ErrUsernameAlreadyBound
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return models.User{}, err
	}
	now := time.Now()
	user := models.User{
		Email: email, Username: username, Password: passwordHash,
		IP: ip, RegIP: ip, LastSignAt: &now, RegisterAt: &now,
	}
	if err := insertAccount(tx, &user); err != nil {
		return models.User{}, err
	}
	return user, nil
}
