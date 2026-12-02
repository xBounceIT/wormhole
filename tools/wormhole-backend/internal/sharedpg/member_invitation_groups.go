package sharedpg

import (
	"context"
	"math"
)

// Store the revision shown to the administrator so a renamed or changed group
// cannot receive a new member under an earlier confirmation.
type MemberInvitationGroup struct {
	GroupID  string `json:"groupId"`
	Revision string `json:"revision"`
}

const MaxInvitationGroups = 64

func ValidMemberInvitationGroups(groups []MemberInvitationGroup) bool {
	if len(groups) > MaxInvitationGroups {
		return false
	}
	previous := ""
	for _, group := range groups {
		_, validID := treeID([]byte(group.GroupID))
		_, validRevision := treeNumber([]byte(group.Revision), 1, math.MaxInt64)
		if !validID || !validRevision || group.GroupID <= previous {
			return false
		}
		previous = group.GroupID
	}
	return true
}

func (s *Session) memberInvitationGroupsSupported(ctx context.Context) (bool, error) {
	return s.serverCapability(ctx, `SELECT (pg_catalog.to_regprocedure(
		'wormhole_api_v1.publish_grouped_member_invitation(bytea,uuid,integer,uuid,integer,bigint,bytea,bytea,bytea,jsonb,text)') IS NOT NULL)::text`)
}

const memberInvitationGroupsSQL = `SELECT status,payload::text FROM wormhole_api_v1.member_invitation_groups(
	pg_catalog.decode($1,'hex'),$2::uuid,pg_catalog.decode($3,'hex'),pg_catalog.decode($4,'hex'))`
const publishGroupedMemberInvitationSQL = `SELECT wormhole_api_v1.publish_grouped_member_invitation(` + serverCAArguments + `,$10::jsonb,$11::text)`
