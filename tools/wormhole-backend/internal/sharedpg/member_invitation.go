package sharedpg

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/xBounceIT/wormhole/tools/wormhole-backend/internal/securemem"
	"github.com/xBounceIT/wormhole/tools/wormhole-backend/internal/vault"
)

type MemberInvitationHandover struct {
	WorkspaceID uuid.UUID          `json:"workspaceId"`
	RequestID   uuid.UUID          `json:"requestId"`
	InviteID    uuid.UUID          `json:"inviteId"`
	Token       string             `json:"token"`
	Bundle      vault.SealedBundle `json:"bundle"`
}

type MemberInvitationRequest struct {
	Login, Name string
	RequestID   uuid.UUID
	Replaces    uuid.UUID
	Groups      []MemberInvitationGroup
	Recipient   []byte
	// PrepareCopy seals the code for native clipboard use. The caller makes
	// that copy available only when the returned handover is successful.
	PrepareCopy func(invite uuid.UUID, expiresAt int64, code []byte) error
}

// IssueMemberInvitation hands the public document and a separately encrypted
// code to the requesting window only after PostgreSQL confirms publication.
// The caller must verify the current custodian's factors before invoking it.
func (s *Session) IssueMemberInvitation(ctx context.Context, trust TrustState, settings Settings,
	keys *vault.UserKeys, request MemberInvitationRequest) (result MemberInvitationHandover, err error) {
	if request.RequestID == uuid.Nil || len(request.Recipient) != 32 {
		return result, ErrConfiguration
	}
	plan, err := s.prepareMember(ctx, trust, settings, keys, request)
	if err != nil {
		return result, err
	}
	defer func() {
		if closeErr := plan.close(); closeErr != nil {
			result = MemberInvitationHandover{}
			err = errors.Join(err, closeErr)
		}
	}()
	token, err := EncodeInvitation(plan.invitation, time.Now())
	if err != nil {
		return result, err
	}
	var display vault.SealedBundle
	identity := plan.invitation.Enrollment.Context
	err = plan.code.With(func(code []byte) error {
		var err error
		display, err = vault.SealInviteDisplay(request.Recipient, request.RequestID, identity, token, code)
		if err != nil {
			return errors.Join(ErrMemberInvitationRecipient, err)
		}
		if request.PrepareCopy != nil {
			return request.PrepareCopy(identity.InviteID, plan.invitation.ExpiresAt, code)
		}
		return nil
	})
	if err != nil {
		return result, err
	}
	if err := s.publishMemberInvitation(ctx, trust, plan); err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	return MemberInvitationHandover{WorkspaceID: identity.WorkspaceID, RequestID: request.RequestID, InviteID: identity.InviteID, Token: token, Bundle: display}, nil
}

var ErrMemberInvitationRecipient = errors.New("invalid member invitation display recipient")
var ErrMemberInvitationUnsupported = errors.New("workspace does not support this invitation operation")

func (s *Session) MemberInvitationSupported(ctx context.Context) (bool, error) {
	return s.serverCapability(ctx, `SELECT (pg_catalog.to_regprocedure(
		'wormhole_api_v1.publish_member_invitation(bytea,uuid,integer,uuid,integer,bigint,bytea,bytea,bytea,jsonb,text)') IS NOT NULL)::text`)
}

// A new member starts without administrator keys or workspace-wide grants.
// The current organisation signs the bootstrap under its existing policy.
type memberInvitationPublication struct {
	Groups     []MemberInvitationGroup      `json:"groups,omitempty"`
	Replaces   *memberInvitationPredecessor `json:"replaces,omitempty"`
	Context    vault.InviteContext          `json:"context"`
	Name       string                       `json:"name"`
	ExpiresAt  int64                        `json:"expiresAt"`
	Encryption vault.UserKeyCertificate     `json:"encryption"`
	Signing    vault.UserKeyCertificate     `json:"signing"`
	State      []byte                       `json:"signedState"`
	Manifest   []byte                       `json:"manifest"`
	Envelope   []byte                       `json:"bootstrap"`
}

type preparedMemberInvitation struct {
	grouped      bool
	invitation   Invitation
	issuer       uuid.UUID
	tlsDigest    []byte
	policyDigest []byte
	publication  []byte
	verifier     []byte
	code         *securemem.Buffer
}

const memberInvitationSignerSQL = `SELECT role_tag,database_name,key_id::text,key_version::text,
encode(enc,'hex'),encode(ciphertext,'hex'),encode(proof,'hex'),floor(extract(epoch from statement_timestamp()))::bigint::text
FROM wormhole_api_v1.member_invitation_signer(` + serverCAArguments + `,$10::text)`
const memberReissueSignerSQL = `SELECT role_tag,database_name,key_id::text,key_version::text,
encode(enc,'hex'),encode(ciphertext,'hex'),encode(proof,'hex'),login_name,display_name,encode(manifest,'hex'),encode(signed_state,'hex'),
floor(extract(epoch from statement_timestamp()))::bigint::text
FROM wormhole_api_v1.member_invitation_reissue_signer(` + serverCAArguments + `,$10::uuid)`
const publishMemberInvitationSQL = `SELECT wormhole_api_v1.publish_member_invitation(` + serverCAArguments + `,$10::jsonb,$11::text)`

// The protected administrator flow supplies a freshly authenticated account.
// Only the organisation signing copy is opened. Account or boundary private
// keys are never placed in an ordinary member's invitation.
func (s *Session) prepareMember(ctx context.Context, trust TrustState, settings Settings,
	keys *vault.UserKeys, request MemberInvitationRequest) (*preparedMemberInvitation, error) {
	login, name := request.Login, request.Name
	if ctx == nil || keys == nil || settings.TLS != TLSVerified || settings.TLSBundle == nil ||
		!adminGroupText(login, 256) || (name != "" && !adminGroupText(name, 4096)) ||
		!ValidMemberInvitationGroups(request.Groups) || (request.Replaces != uuid.Nil && len(request.Groups) != 0) {
		return nil, ErrConfiguration
	}
	if _, err := vault.SharedSalt(trust.WorkspaceID.String(), login); err != nil {
		return nil, err
	}
	anchor, err := accountResetIssuer(trust, settings.TLSBundle, keys)
	if err != nil {
		return nil, err
	}
	statement, parameter, maxBytes, columns := memberInvitationSignerSQL, login, 2048, 8
	if len(request.Groups) != 0 {
		supported, err := s.memberInvitationGroupsSupported(ctx)
		if err != nil {
			return nil, err
		}
		if !supported {
			return nil, ErrMemberInvitationUnsupported
		}
	}
	if request.Replaces != uuid.Nil {
		supported, err := s.serverCapability(ctx, `SELECT (pg_catalog.to_regprocedure(
			'wormhole_api_v1.member_invitation_reissue_signer(bytea,uuid,integer,uuid,integer,bigint,bytea,bytea,bytea,uuid)') IS NOT NULL)::text`)
		if err != nil {
			return nil, err
		}
		if !supported {
			return nil, ErrMemberInvitationUnsupported
		}
		statement, parameter, maxBytes, columns = memberReissueSignerSQL, request.Replaces.String(), 48*1024, 12
	}
	var plan *preparedMemberInvitation
	err = s.queryServerCA(ctx, trust, statement, [][]byte{[]byte(parameter)}, maxBytes, 1, columns, func(rows [][][]byte) error {
		if len(rows) == 0 {
			return nil
		}
		if len(rows) != 1 || len(rows[0]) != columns {
			return ErrAdmissionResponse
		}
		row := rows[0]
		now := time.Now()
		expiry, err := memberInvitationExpiry(row[columns-1], now)
		if err != nil {
			return err
		}
		tag := string(row[0])
		if string(row[1]) != settings.Database || settings.DeviceRole != "wh_"+tag+"_d_"+trust.DeviceID.String() {
			return ErrAdmissionResponse
		}
		ref, sealed, err := parseServerCAOrgCopy(row[2:7])
		if err != nil || ref != anchor.Signer {
			return ErrAdmissionResponse
		}
		var subject memberInvitationSubject
		if request.Replaces == uuid.Nil {
			subject = memberInvitationSubject{account: uuid.New(), login: login, name: name, sequence: 1, groups: request.Groups}
		} else {
			if string(row[7]) != login || string(row[8]) != name {
				return nil
			}
			manifest, manifestErr := hex.DecodeString(string(row[9]))
			state, stateErr := hex.DecodeString(string(row[10]))
			if manifestErr != nil || stateErr != nil {
				return ErrAdmissionResponse
			}
			subject, err = verifyMemberInvitationPredecessor(anchor, request.Replaces, login, name, manifest, state)
			if errors.Is(err, ErrAccountRevision) {
				return nil
			}
			if err != nil {
				return err
			}
		}
		seed, err := openServerCAOrgCopy(trust, ref, sealed, keys.EncryptionPrivate, keys.SigningSeed)
		if err != nil {
			return err
		}
		defer vault.Wipe(seed)
		plan, err = prepareMemberInvitation(trust, settings.TLSBundle, tag, settings.Database, settings.Endpoints, subject, seed, now, expiry)
		return err
	})
	if err != nil {
		if plan != nil {
			plan.close()
		}
		return nil, err
	}
	if plan == nil {
		return nil, ErrAccountRevision
	}
	return plan, nil
}

func (s *Session) publishMemberInvitation(ctx context.Context, trust TrustState, plan *preparedMemberInvitation) error {
	if ctx == nil || plan == nil || plan.code == nil || plan.issuer != trust.UserID || plan.invitation.WorkspaceID != trust.WorkspaceID ||
		trust.Account == nil || trust.Enrollment == nil || !bytes.Equal(plan.tlsDigest, trust.TLSDigest) ||
		!bytes.Equal(plan.policyDigest, trust.PolicyDigest) || plan.invitation.ExpiresAt <= time.Now().Unix() {
		return ErrConfiguration
	}
	ready, err := s.serverCapability(ctx, accountResetPublicationReadySQL)
	if err != nil {
		return err
	}
	if !ready {
		return ErrAccountResetLogging
	}
	statement := publishMemberInvitationSQL
	if plan.grouped {
		statement = publishGroupedMemberInvitationSQL
	}
	return s.queryServerCA(ctx, trust, statement, [][]byte{plan.publication, plan.verifier}, 64, 1, 1, func(rows [][][]byte) error {
		if len(rows) != 1 || len(rows[0]) != 1 || string(rows[0][0]) != "published" {
			return ErrAdmissionResponse
		}
		return nil
	})
}

func (p *preparedMemberInvitation) close() error {
	vault.Wipe(p.verifier)
	p.verifier = nil
	if p.code == nil {
		return nil
	}
	if err := p.code.Close(); err != nil {
		return err
	}
	p.code = nil
	return nil
}

// PostgreSQL enforces a 72-hour ceiling on its own clock. A workstation
// slightly ahead must still be able to invite a member.
func memberInvitationExpiry(serverClock []byte, now time.Time) (int64, error) {
	server, err := strconv.ParseInt(string(serverClock), 10, 64)
	if err != nil || server <= 0 || server <= now.Add(-72*time.Hour).Unix() {
		return 0, ErrAdmissionResponse
	}
	return time.Unix(min(server, now.Unix()), 0).Add(72 * time.Hour).Unix(), nil
}

func prepareMemberInvitation(trust TrustState, tls *VerifiedTLSBundle, roleTag, database string, endpoints []Endpoint,
	subject memberInvitationSubject, seed []byte, now time.Time, expiry int64) (*preparedMemberInvitation, error) {
	if subject.account == uuid.Nil || !adminGroupText(subject.login, 256) || (subject.name != "" && !adminGroupText(subject.name, 4096)) || len(seed) != ed25519.SeedSize || now.IsZero() {
		return nil, ErrConfiguration
	}
	anchor, err := authenticatedServerCAContext(trust, tls)
	if err != nil {
		return nil, err
	}
	signer := ed25519.NewKeyFromSeed(seed)
	defer vault.Wipe(signer)
	if !bytes.Equal(signer.Public().(ed25519.PublicKey), anchor.Organisation) {
		return nil, vault.ErrAuthentication
	}
	identity := vault.InviteContext{WorkspaceID: trust.WorkspaceID, UserID: subject.account, InviteID: uuid.New(),
		KeyID: uuid.New(), KeyVersion: 1, LoginName: subject.login}
	invitation := verifiedEnrollmentInvitation(identity, roleTag, database, endpoints, anchor.Organisation, tls.Encode(), expiry)
	if err := invitation.Validate(now); err != nil {
		return nil, err
	}
	bootstrap, err := vault.NewInviteBootstrap(anchor.Organisation)
	if err != nil {
		return nil, err
	}
	defer bootstrap.Wipe()
	public, err := (&vault.UserKeys{EncryptionPrivate: bootstrap.EncryptionPrivate, SigningSeed: bootstrap.SigningSeed}).Public()
	if err != nil {
		return nil, err
	}
	certification, err := certifyInvitationBootstrap(identity, anchor.Signer, public, subject.sequence, signer)
	if err != nil {
		return nil, err
	}
	manifest, err := vault.SignInviteManifest(vault.InviteManifest{FormatVersion: 1, Context: identity, Revision: 1,
		ExpiresAt: invitation.ExpiresAt, Bootstrap: public, Issuers: []vault.InviteIssuer{}, Copies: []vault.KeyCopyBinding{}}, seed)
	if err != nil {
		return nil, err
	}
	wire := memberInvitationPublication{Context: identity, Name: subject.name, Groups: subject.groups, Replaces: subject.replaces, ExpiresAt: invitation.ExpiresAt,
		Encryption: certification.Encryption, Signing: certification.Signing}
	if wire.State, err = vault.EncodeUserKeyState(certification.State); err != nil {
		return nil, err
	}
	if wire.Manifest, err = vault.EncodeInviteManifest(manifest); err != nil {
		return nil, err
	}
	code, err := securemem.New(vault.InviteCodeBytes, false)
	if err != nil {
		return nil, err
	}
	result := &preparedMemberInvitation{invitation: invitation, issuer: trust.UserID, code: code, grouped: len(subject.groups) != 0,
		tlsDigest: bytes.Clone(trust.TLSDigest), policyDigest: bytes.Clone(trust.PolicyDigest)}
	err = code.With(func(secret []byte) error {
		rand.Read(secret)
		envelope, err := invitation.SealBootstrap(secret, bootstrap, now)
		if err != nil {
			return err
		}
		if wire.Envelope, err = EncodeInvitationBootstrapEnvelope(invitation, envelope, now); err != nil {
			return err
		}
		_, result.verifier, err = invitation.EnrollmentVerifier(secret, now)
		return err
	})
	if err == nil {
		result.publication, err = json.Marshal(wire)
	}
	if err != nil {
		return nil, errors.Join(err, result.close())
	}
	return result, nil
}
