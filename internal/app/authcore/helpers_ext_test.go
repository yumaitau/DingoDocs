package authcore_test

import "dingodocs/internal/authz"

func authzActor(org, user string) authz.Actor {
	return authz.Actor{OrganisationID: org, UserID: user}
}
