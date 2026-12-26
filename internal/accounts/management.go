package accounts

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/deicod/auth/core"
	"github.com/deicod/auth/core/services"
	"github.com/google/uuid"
)

var (
	ErrAdministratorRequired = errors.New("administrator access required")
	ErrLastAdministrator     = errors.New("at least one active administrator is required")
	ErrAccountAlreadyActive  = errors.New("account has already been activated")
)

const (
	invitationPrefix = "invite-"
	invitationTTL    = 24 * time.Hour
)

type ManagedUser struct {
	core.UserPublic
	ActiveSessions int
}

type NewUser struct {
	Email    string
	Username string
	Role     core.Role
	Password string
}

type Invitation struct {
	User core.UserPublic
	Code string
}

type managementTransaction struct {
	*services.Transaction
	queryRow           func(string, ...any) rowScanner
	exec               func(string, ...any) error
	createUser         func(core.User) (core.UserPublic, error)
	listUsers          func() ([]ManagedUser, error)
	insertVerification func(core.VerificationToken) error
}

type rowScanner interface {
	Scan(...any) error
}

type userRows interface {
	rowScanner
	Next() bool
	Err() error
}

func scanUsers(rows userRows) ([]ManagedUser, error) {
	var users []ManagedUser
	for rows.Next() {
		var user ManagedUser
		if err := rows.Scan(&user.ID, &user.Email, &user.Username, &user.Role, &user.IsVerified, &user.ActiveSessions); err != nil {
			return nil, err
		}
		users = append(users, user)
	}
	return users, rows.Err()
}

const listUsersPrefix = `
	SELECT CAST(u.id AS TEXT), u.email, u.username, u.role, u.is_verified,
	       (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id AND NOT s.revoked AND `

const listUsersSuffix = `)
	FROM users u ORDER BY LOWER(u.username), u.id`

func (tx managementTransaction) user(id core.ID) (core.UserPublic, error) {
	parsed, err := uuid.Parse(string(id))
	if err != nil {
		return core.UserPublic{}, core.ErrUserNotFound
	}
	var user core.UserPublic
	err = tx.queryRow(`SELECT CAST(id AS TEXT), email, username, role, is_verified FROM users WHERE id = $1`, parsed.String()).
		Scan(&user.ID, &user.Email, &user.Username, &user.Role, &user.IsVerified)
	if errors.Is(err, sql.ErrNoRows) {
		return core.UserPublic{}, core.ErrUserNotFound
	}
	return user, err
}

func (s *Store) manageAccounts(ctx context.Context, write bool, fn func(context.Context, managementTransaction) error) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return s.accountTransaction(ctx, write, fn)
}

func (s *Store) withAdministrator(ctx context.Context, actor core.ID, write bool, fn func(context.Context, managementTransaction) error) error {
	return s.manageAccounts(ctx, write, func(ctx context.Context, tx managementTransaction) error {
		user, err := tx.user(actor)
		if errors.Is(err, core.ErrUserNotFound) || (err == nil && (!user.IsVerified || user.Role != core.RoleAdmin)) {
			return ErrAdministratorRequired
		}
		if err != nil {
			return err
		}
		return fn(ctx, tx)
	})
}

func (s *Store) ListUsers(ctx context.Context, actor core.ID) ([]ManagedUser, error) {
	var users []ManagedUser
	err := s.withAdministrator(ctx, actor, false, func(_ context.Context, tx managementTransaction) error {
		var err error
		users, err = tx.listUsers()
		return err
	})
	return users, err
}

func (s *Store) CreateUser(ctx context.Context, actor core.ID, cmd NewUser) (core.UserPublic, error) {
	invitation, err := s.provisionUser(ctx, actor, cmd, false)
	return invitation.User, err
}

func (s *Store) InviteUser(ctx context.Context, actor core.ID, cmd NewUser) (Invitation, error) {
	// Keep the pending account inaccessible until the recipient sets a password.
	cmd.Password = rand.Text()
	return s.provisionUser(ctx, actor, cmd, true)
}

func (s *Store) provisionUser(ctx context.Context, actor core.ID, cmd NewUser, pending bool) (Invitation, error) {
	if !validRole(cmd.Role) {
		return Invitation{}, core.ErrInvalidInput
	}
	user, err := prepareCredentials(ctx, core.RegisterCommand{
		Email: cmd.Email, Username: cmd.Username, Password: cmd.Password,
	})
	if err != nil {
		return Invitation{}, err
	}
	user.Role = cmd.Role
	if !pending {
		markVerified(&user)
	}

	var result Invitation
	err = s.withAdministrator(ctx, actor, true, func(_ context.Context, tx managementTransaction) error {
		var err error
		result.User, err = tx.createUser(user)
		if err != nil || !pending {
			return err
		}
		result.Code, err = tx.issueInvitation(result.User.ID)
		return err
	})
	if err != nil {
		return Invitation{}, err
	}
	return result, nil
}

func (s *Store) RenewInvitation(ctx context.Context, actor, target core.ID) (Invitation, error) {
	var result Invitation
	err := s.withAdministrator(ctx, actor, true, func(_ context.Context, tx managementTransaction) error {
		var err error
		result.User, err = tx.user(target)
		if err != nil {
			return err
		}
		if result.User.IsVerified {
			return ErrAccountAlreadyActive
		}
		result.Code, err = tx.issueInvitation(result.User.ID)
		return err
	})
	if err != nil {
		result.Code = ""
	}
	return result, err
}

func (tx managementTransaction) issueInvitation(userID core.ID) (string, error) {
	if err := tx.exec(`DELETE FROM verification_tokens WHERE user_id = $1`, string(userID)); err != nil {
		return "", err
	}
	code := invitationPrefix + rand.Text()
	hash := sha256.Sum256([]byte(code))
	now := time.Now().UTC()
	err := tx.insertVerification(core.VerificationToken{
		UserID: userID, TokenHash: hex.EncodeToString(hash[:]), CreatedAt: now, ExpiresAt: now.Add(invitationTTL),
	})
	if err != nil {
		return "", err
	}
	return code, nil
}

func (s *Store) AcceptInvitation(ctx context.Context, code, password string) (core.UserPublic, error) {
	if len(code) > core.MaxTokenLength {
		return core.UserPublic{}, core.ErrTokenNotFound
	}
	code = strings.TrimSpace(code)
	if !strings.HasPrefix(code, invitationPrefix) {
		return core.UserPublic{}, core.ErrTokenNotFound
	}
	var accepted core.UserPublic
	err := s.manageAccounts(ctx, true, func(ctx context.Context, tx managementTransaction) error {
		result, err := tx.VerifyEmail(ctx, core.VerifyEmailCommand{Token: code}, func(ctx context.Context, mutation core.Mutation) error {
			user, err := tx.user(mutation.UserID)
			if err != nil {
				return err
			}
			if user.IsVerified {
				return ErrAccountAlreadyActive
			}
			credentials, err := prepareCredentials(ctx, core.RegisterCommand{
				Email: user.Email, Username: user.Username, Password: password,
			})
			if err != nil {
				return err
			}
			return tx.exec(`UPDATE users SET password_hash = $1 WHERE id = $2`, credentials.PasswordHash, string(user.ID))
		})
		if err != nil {
			return err
		}
		if err := tx.RevokeSessionsByUser(ctx, result.User.ID); err != nil {
			return err
		}
		accepted = result.User
		return nil
	})
	if err != nil {
		return core.UserPublic{}, err
	}
	return accepted, nil
}

func (s *Store) UpdateUserRole(ctx context.Context, actor, target core.ID, role core.Role) (core.UserPublic, error) {
	if !validRole(role) {
		return core.UserPublic{}, core.ErrInvalidInput
	}
	var user core.UserPublic
	err := s.withAdministrator(ctx, actor, true, func(ctx context.Context, tx managementTransaction) error {
		var err error
		user, err = tx.user(target)
		if err != nil || user.Role == role {
			return err
		}
		if user.Role == core.RoleAdmin && user.IsVerified {
			var exists bool
			if err := tx.queryRow(`SELECT EXISTS (SELECT 1 FROM users WHERE role = $1 AND is_verified AND id <> $2)`,
				core.RoleAdmin, string(user.ID)).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return ErrLastAdministrator
			}
		}
		_, err = tx.UpdateRole(ctx, user.ID, role)
		return err
	})
	return user, err
}

func (s *Store) RevokeUserSessions(ctx context.Context, actor, target core.ID) (core.UserPublic, error) {
	var user core.UserPublic
	err := s.withAdministrator(ctx, actor, true, func(ctx context.Context, tx managementTransaction) error {
		var err error
		user, err = tx.user(target)
		if err != nil {
			return err
		}
		return tx.RevokeSessionsByUser(ctx, user.ID)
	})
	return user, err
}

func validRole(role core.Role) bool {
	return role == core.RoleUser || role == core.RoleAdmin
}
