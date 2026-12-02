package sharedpg

import (
	"crypto/sha256"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/xBounceIT/wormhole/tools/wormhole-backend/internal/vault"
)

type memberInvitationSubject struct {
	account     uuid.UUID
	login, name string
	sequence    uint64
	replaces    *memberInvitationPredecessor
	groups      []MemberInvitationGroup
}

type memberInvitationPredecessor struct {
	InviteID       uuid.UUID `json:"inviteId"`
	ManifestDigest []byte    `json:"manifestDigest"`
	StateDigest    []byte    `json:"stateDigest"`
}

// Reissue only an ordinary, ungrouped enrollment. Authenticate its immutable
// login and user ID before preparing fresh keys for that same account.
func verifyMemberInvitationPredecessor(anchor vault.UserKeyTrust, selected uuid.UUID, login, name string, rawManifest, rawState []byte) (memberInvitationSubject, error) {
	var empty memberInvitationSubject
	manifest, err := vault.DecodeInviteManifest(rawManifest)
	if err != nil {
		return empty, err
	}
	identity := manifest.Context
	if selected == uuid.Nil || identity.InviteID != selected || identity.WorkspaceID != anchor.WorkspaceID || identity.LoginName != login {
		return empty, vault.ErrAuthentication
	}
	// An expired manifest is evidence of its former holder. Only the new
	// invitation will be evaluated for live admission.
	if err := vault.VerifyInviteManifest(manifest, identity, anchor.Organisation, 1, manifest.ExpiresAt, time.Unix(manifest.ExpiresAt-1, 0)); err != nil {
		return empty, err
	}
	state, err := vault.DecodeUserKeyState(rawState)
	if err != nil {
		return empty, err
	}
	target := vault.UserKeyTrust{WorkspaceID: anchor.WorkspaceID, UserID: identity.UserID, Organisation: anchor.Organisation,
		Signer: anchor.Signer, MinimumSequence: 1, MinimumWrappingRevision: 1}
	if err := vault.VerifyUserKeyState(state, target); err != nil {
		return empty, err
	}
	if state.Encryption != (vault.KeyRef{ID: identity.KeyID, Version: identity.KeyVersion}) {
		return empty, vault.ErrAuthentication
	}
	if !state.Active || state.Sequence >= math.MaxInt64 || manifest.Revision != 1 || len(manifest.Copies) != 0 || len(manifest.Issuers) != 0 {
		return empty, ErrAccountRevision
	}
	manifestDigest := sha256.Sum256(rawManifest)
	stateDigest := sha256.Sum256(rawState)
	return memberInvitationSubject{account: identity.UserID, login: login, name: name, sequence: state.Sequence + 1,
		replaces: &memberInvitationPredecessor{InviteID: selected, ManifestDigest: manifestDigest[:], StateDigest: stateDigest[:]}}, nil
}
