package pages

import "github.com/deicod/auth/core"

type UserForm struct {
	Email      string
	Username   string
	Role       core.Role
	Invitation bool
}

func (f UserForm) forForm(invitation bool) UserForm {
	if f.Invitation == invitation {
		return f
	}
	return UserForm{}
}
