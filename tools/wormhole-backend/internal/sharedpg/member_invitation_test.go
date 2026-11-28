package sharedpg

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/xBounceIT/wormhole/tools/wormhole-backend/internal/sharedpg/deploy"
	"github.com/xBounceIT/wormhole/tools/wormhole-backend/internal/vault"
)

func TestMemberInvitationExpiryHonorsBothClocks(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for _, skew := range []time.Duration{-5 * time.Minute, 0, 5 * time.Minute} {
		server := now.Add(skew)
		expiry, err := memberInvitationExpiry([]byte(strconv.FormatInt(server.Unix(), 10)), now)
		if err != nil || expiry != min(server.Unix(), now.Unix())+int64(72*time.Hour/time.Second) {
			t.Fatal("72-hour validity with clock skew", skew, err)
		}
	}
	for _, value := range []string{"invalid", "0", strconv.FormatInt(now.Add(-72*time.Hour).Unix(), 10)} {
		if _, err := memberInvitationExpiry([]byte(value), now); !errors.Is(err, ErrAdmissionResponse) {
			t.Fatal("invalid or expired server time accepted", err)
		}
	}
}

func TestPostgresMemberInvitationUpgradePreservesPendingBootstrap(t *testing.T) {
	database, password := postgresTestClusterTLS(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	db, err := Connect(ctx, database, password)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDeploymentConnection(db)
	const tag = "memberupgrade"
	script, err := deploy.SchemaScript(tag, testHintID)
	if err != nil {
		t.Fatal(err)
	}
	legacy, _, present := strings.Cut(script, "-- Version 104:")
	if !present {
		t.Fatal("missing schema 103 upgrade fixture")
	}
	run := func(sql string) {
		t.Helper()
		if _, err := db.Exec(ctx, sql).ReadAll(); err != nil {
			t.Fatal(err)
		}
	}
	run(legacy + "COMMIT;")
	run(`INSERT INTO wormhole_data.users(id,login_name) VALUES(gen_random_uuid(),'pending');
		INSERT INTO wormhole_data.keys(key_id,key_version,kind,owner_id,status,suite,public_key)
		SELECT gen_random_uuid(),1,x.kind,u.id,'pending',x.suite,decode(repeat('ab',32),'hex')
		FROM wormhole_data.users u CROSS JOIN (VALUES('user-enc',2),('user-sign',1)) AS x(kind,suite);
		INSERT INTO wormhole_data.invites(id,user_id,kind,code_hash,created_by,expires_at,bootstrap_enc_key_id,bootstrap_enc_key_version,
			bootstrap_sign_key_id,bootstrap_sign_key_version,bootstrap_envelope,manifest,manifest_revision,member_request_digest)
		SELECT gen_random_uuid(),u.id,'invite',decode(repeat('ab',32),'hex'),u.id,now()+interval '1 day',e.key_id,1,s.key_id,1,
			decode(repeat('12',24),'hex'),convert_to('{}','UTF8'),1,decode(repeat('cd',32),'hex')
		FROM wormhole_data.users u JOIN wormhole_data.keys e ON e.owner_id=u.id AND e.kind='user-enc'
		JOIN wormhole_data.keys s ON s.owner_id=u.id AND s.kind='user-sign'`)
	upgrade, err := deploy.NextMigrationScript(tag, testHintID, 103)
	if err != nil {
		t.Fatal(err)
	}
	run(upgrade)
	row, err := readDeploymentRow(ctx, db, `SELECT (count(*)=1)::text FROM wormhole_data.invites i JOIN wormhole_data.users u ON u.id=i.user_id
		WHERE u.login_name='pending' AND i.superseded_by IS NULL AND i.used_at IS NULL AND i.bootstrap_envelope=decode(repeat('12',24),'hex')
		AND i.member_request_digest=decode(repeat('cd',32),'hex')`, 1)
	if err != nil || string(row[0]) != "true" {
		t.Fatal("schema upgrade changed existing pending enrollment", err)
	}
}

func TestMemberInvitationPredecessorAuthenticatesExpiredIdentity(t *testing.T) {
	public, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Wipe(signer)
	pin := vault.UserKeyTrust{WorkspaceID: uuid.New(), UserID: uuid.New(), Organisation: public, Signer: vault.KeyRef{ID: uuid.New(), Version: 1}}
	seed := signer.Seed()
	defer vault.Wipe(seed)
	certificate, state := historicalEnrollmentFixture(t, pin, seed, "member", 4)
	manifest := certificate.Manifest
	manifest.ExpiresAt = time.Now().Add(-time.Hour).Unix()
	manifest, err = vault.SignInviteManifest(manifest, seed)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := vault.EncodeInviteManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := vault.EncodeUserKeyState(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.VerifyInviteManifest(manifest, manifest.Context, public, 1, manifest.ExpiresAt, time.Now()); err == nil {
		t.Fatal("expired invitation valid for admission")
	}
	oldID := manifest.Context.InviteID
	subject, err := verifyMemberInvitationPredecessor(pin, oldID, "member", "Demo", raw, signed)
	expected := sha256.Sum256(raw)
	if err != nil || subject.account != pin.UserID || subject.sequence != 5 || subject.replaces == nil ||
		subject.replaces.InviteID != oldID || !bytes.Equal(subject.replaces.ManifestDigest, expected[:]) {
		t.Fatal("original identity or sequence lost", err)
	}
	if _, err := verifyMemberInvitationPredecessor(pin, uuid.New(), "member", "Demo", raw, signed); !errors.Is(err, vault.ErrAuthentication) {
		t.Fatal("different invitation selected")
	}
	if _, err := verifyMemberInvitationPredecessor(pin, oldID, "different", "Demo", raw, signed); !errors.Is(err, vault.ErrAuthentication) {
		t.Fatal("different login accepted")
	}
	updated := manifest
	updated.Revision++
	updated, err = vault.SignInviteManifest(updated, seed)
	if err != nil {
		t.Fatal(err)
	}
	newRevision, err := vault.EncodeInviteManifest(updated)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyMemberInvitationPredecessor(pin, oldID, "member", "Demo", newRevision, signed); !errors.Is(err, ErrAccountRevision) {
		t.Fatal("valid newer manifest must be reviewed without losing the session", err)
	}
	manifest.Signature[0] ^= 1
	modified, err := vault.EncodeInviteManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyMemberInvitationPredecessor(pin, oldID, "member", "Demo", modified, signed); err == nil {
		t.Fatal("unauthenticated invitation accepted")
	}
	state.Signature[0] ^= 1
	modifiedState, err := vault.EncodeUserKeyState(state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyMemberInvitationPredecessor(pin, oldID, "member", "Demo", raw, modifiedState); err == nil {
		t.Fatal("unauthenticated account state accepted")
	}
}

func TestPostgresMemberInvitation(t *testing.T) {
	database, password := postgresTestClusterTLS(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	dba, err := Connect(ctx, database, password)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDeploymentConnection(dba)
	workspace := uuid.New()
	const tag = "memberscope"
	if _, err := DeploySchema(ctx, database, password, tag, workspace.String()); err != nil {
		t.Fatal(err)
	}
	rls := "BEGIN; SET LOCAL ROLE wh_" + tag + "_owner; SELECT wormhole_data.set_row_security('" + workspace.String() + "',true); COMMIT"
	if _, err := dba.Exec(ctx, rls).ReadAll(); err != nil {
		t.Fatal("enable row security for member enrollment", err)
	}
	first, factors, err := prepareWorkspaceBootstrapFromDeployment(ctx, database, password, workspace, tag, "admin", vault.Standard, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer factors.wipe()
	if _, err := publishWorkspaceBootstrap(ctx, first, database.DeviceRole, password, factors.invitationCode[:]); err != nil {
		t.Fatal(err)
	}
	ask := bytes.Repeat([]byte{45}, 32)
	defer vault.Wipe(ask)
	joinTestAdministrator(t, ctx, first.invitation, factors.invitationCode[:], first.organisation.Signing, first.recovery.Signing, ask, nil,
		func(admin *Session, trust TrustState, tls *VerifiedTLSBundle, keys *vault.UserKeys) {
			settings := Settings{Endpoints: database.Endpoints, Database: database.Database, TLS: TLSVerified, TLSBundle: tls,
				DeviceRole: "wh_" + tag + "_d_" + trust.DeviceID.String()}
			member := MemberInvitationRequest{Login: "operator", Name: "Operations member"}
			for i, name := range []string{"Engineering", "Operations", "Managed team"} {
				id := "12000000-0000-4000-8000-00000000000" + strconv.Itoa(i+1)
				result, err := admin.AdminGroups(ctx, trust, AdminGroupRequest{Action: "create", GroupID: id, Name: name})
				if err != nil || result.Status != "changed" {
					t.Fatal("create enrollment group", name, result.Status, err)
				}
				member.Groups = append(member.Groups, MemberInvitationGroup{GroupID: id, Revision: "1"})
			}
			managed := member.Groups[2]
			member.Groups = member.Groups[:2:2]
			marker := dba.ExecParams(ctx, `INSERT INTO wormhole_data.keys(key_id,key_version,kind,owner_id,status,suite,public_key)
				VALUES(gen_random_uuid(),1,'group',$1::uuid,'pending',2,decode(repeat('fe',32),'hex'))`,
				[][]byte{[]byte(managed.GroupID)}, nil, nil, nil).Read()
			if marker.Err != nil {
				t.Fatal("create managed group fixture", marker.Err)
			}
			options, err := admin.AdminGroups(ctx, trust, AdminGroupRequest{Action: "list-invitable"})
			if err != nil || options.Page == nil || len(options.Page.Entries) != 2 ||
				options.Page.Entries[0].ID != member.Groups[0].GroupID || options.Page.Entries[1].ID != member.Groups[1].GroupID {
				t.Fatal("initial enrollment should offer only groups without managed keys", options, err)
			}
			draft, err := admin.prepareMember(ctx, trust, settings, keys, member)
			if err != nil || draft == nil {
				t.Fatal("prepare member", err)
			}
			defer draft.close()
			concurrent, err := admin.prepareMember(ctx, trust, settings, keys, MemberInvitationRequest{Login: "operator", Name: "Other display name"})
			if err != nil {
				t.Fatal(err)
			}
			defer concurrent.close()
			var publication memberInvitationPublication
			if err := json.Unmarshal(draft.publication, &publication); err != nil {
				t.Fatal(err)
			}
			manifest, err := vault.DecodeInviteManifest(publication.Manifest)
			if err != nil || len(manifest.Issuers) != 0 || len(manifest.Copies) != 0 {
				t.Fatal("initial member received workspace key copies", err)
			}
			if err := admin.publishMemberInvitation(ctx, trust, draft); !errors.Is(err, ErrAccountResetLogging) {
				t.Fatal("publication with parameter logging", err)
			}
			device := pgx.Identifier{settings.DeviceRole}.Sanitize()
			if _, err := dba.Exec(ctx, "GRANT SET ON PARAMETER log_parameter_max_length TO "+device).ReadAll(); err != nil {
				t.Fatal(err)
			}
			if _, err := admin.Query(ctx, "SET log_parameter_max_length=0", nil); err != nil {
				t.Fatal(err)
			}
			for _, invalid := range []MemberInvitationGroup{{GroupID: member.Groups[1].GroupID, Revision: "2"}, managed} {
				proposal, err := admin.prepareMember(ctx, trust, settings, keys, MemberInvitationRequest{
					Login: "stale-selection", Groups: []MemberInvitationGroup{member.Groups[0], invalid},
				})
				if err != nil {
					t.Fatal(err)
				}
				err = admin.publishMemberInvitation(ctx, trust, proposal)
				proposal.close()
				if !errors.Is(err, ErrAccountRevision) {
					t.Fatal("changed or managed group accepted", err)
				}
				row, err := readDeploymentRow(ctx, dba, `SELECT (NOT EXISTS(SELECT FROM wormhole_data.users WHERE login_name='stale-selection')
					AND NOT EXISTS(SELECT FROM wormhole_data.groups WHERE row_version<>1))::text`, 1)
				if err != nil || string(row[0]) != "true" {
					t.Fatal("failed selection committed a partial account or membership", err)
				}
			}
			request := MemberInvitationRequest{Login: "teammate", RequestID: uuid.New(), Recipient: make([]byte, 32)}
			if handover, err := admin.IssueMemberInvitation(ctx, trust, settings, keys, request); !errors.Is(err, ErrMemberInvitationRecipient) || handover.Token != "" {
				t.Fatal("issuing to an invalid protected window", err)
			}
			recipient, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			request.Recipient = recipient.PublicKey().Bytes()
			handover, err := admin.IssueMemberInvitation(ctx, trust, settings, keys, request)
			if err != nil || handover.WorkspaceID != workspace || handover.RequestID != request.RequestID || len(handover.Bundle.Ciphertext) != vault.InviteCodeBytes+16 {
				t.Fatal("protected invitation delivery", err)
			}
			document, err := DecodeInvitation(handover.Token, time.Now())
			if err != nil || document.LoginName != "teammate" || document.Enrollment.Context.InviteID != handover.InviteID {
				t.Fatal("delivered public document did not match its member", err)
			}
			for _, condition := range []string{"attempts=5", "created_at=now()-interval '4 days',expires_at=now()-interval '1 day'"} {
				row := dba.ExecParams(ctx, "UPDATE wormhole_data.invites SET "+condition+" WHERE id=$1::uuid",
					[][]byte{[]byte(handover.InviteID.String())}, nil, nil, nil).Read()
				if row.Err != nil || row.CommandTag.RowsAffected() != 1 {
					t.Fatal("set fixture invitation state", row.Err)
				}
				request.Replaces, request.RequestID = handover.InviteID, uuid.New()
				next, err := admin.IssueMemberInvitation(ctx, trust, settings, keys, request)
				if err != nil || next.InviteID == request.Replaces || next.Token == handover.Token {
					t.Fatal("reissue after lockout or expiry", err)
				}
				handover = next
			}
			for range 2 {
				if err := admin.publishMemberInvitation(ctx, trust, draft); err != nil {
					t.Fatal("publish or reconcile member invitation", err)
				}
			}
			if err := admin.publishMemberInvitation(ctx, trust, concurrent); !errors.Is(err, ErrAccountRevision) {
				t.Fatal("competing publication changed the existing member", err)
			}
			if other, err := admin.prepareMember(ctx, trust, settings, keys, member); !errors.Is(err, ErrAccountRevision) || other != nil {
				t.Fatal("duplicate initial issuance", err)
			}
			assigned := member.Groups
			member.Groups = nil
			member.Replaces = draft.invitation.Enrollment.Context.InviteID
			replacement, err := admin.prepareMember(ctx, trust, settings, keys, member)
			if err != nil {
				t.Fatal("prepare replacement", err)
			}
			defer replacement.close()
			competing, err := admin.prepareMember(ctx, trust, settings, keys, member)
			if err != nil {
				t.Fatal("prepare competing replacement", err)
			}
			defer competing.close()
			pending := NewSession()
			defer pending.Close(context.Background())
			if err := draft.code.With(func(code []byte) error {
				return pending.OpenInitialInvitation(ctx, draft.invitation, code, vault.Default, vault.Default, false)
			}); err != nil {
				t.Fatal("open original invitation before replacement", err)
			}
			if _, err := pending.InvitationBootstrap(ctx, draft.invitation); err != nil {
				t.Fatal("read original invitation before replacement", err)
			}
			if replacement.invitation.Enrollment.Context.UserID != draft.invitation.Enrollment.Context.UserID ||
				replacement.invitation.Enrollment.Context.InviteID == member.Replaces || replacement.invitation.Enrollment.Context.KeyID == draft.invitation.Enrollment.Context.KeyID {
				t.Fatal("replacement lost the member identity or reused old bootstrap keys")
			}
			for range 2 {
				if err := admin.publishMemberInvitation(ctx, trust, replacement); err != nil {
					t.Fatal("publish or reconcile replacement", err)
				}
			}
			if material, err := pending.InvitationBootstrap(ctx, draft.invitation); err == nil || material != nil {
				t.Fatal("previously connected enrollment still read the replaced bootstrap", err)
			}
			if err := admin.publishMemberInvitation(ctx, trust, competing); !errors.Is(err, ErrAccountRevision) {
				t.Fatal("competing replacement changed the current invitation", err)
			}
			if err := draft.code.With(func(code []byte) error {
				old := NewSession()
				defer old.Close(context.Background())
				if err := old.OpenInitialInvitation(ctx, draft.invitation, code, vault.Default, vault.Default, false); err == nil {
					t.Fatal("previous invitation still admits a new connection")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if err := replacement.code.With(func(code []byte) error {
				joinConfirmedTestAccount(t, ctx, replacement.invitation, code, first.organisation.Signing, first.recovery.Signing, ask, false,
					func(member *Session, _ *AccountMaster, _ *UnverifiedAccountKeys, _ TrustState, _ *VerifiedTLSBundle) error {
						page, err := member.AdminInventory(ctx, AdminInventoryRequest{Kind: "invitations"})
						if err != nil || page != nil {
							t.Fatal("regular member received admin invitation inventory", err)
						}
						return nil
					})
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if err := admin.publishMemberInvitation(ctx, trust, replacement); !errors.Is(err, ErrAccountRevision) {
				t.Fatal("repeated issuance of a redeemed invite", err)
			}
			member.Replaces = replacement.invitation.Enrollment.Context.InviteID
			for _, group := range assigned {
				reply, err := admin.AdminGroups(ctx, trust, AdminGroupRequest{Action: "members", GroupID: group.GroupID, Revision: "2"})
				if err != nil || reply.Page == nil || len(reply.Page.Entries) != 1 || reply.Page.Entries[0].Login != member.Login {
					t.Fatal("membership not preserved through replay, reissue and redemption", group, reply, err)
				}
			}
			if next, err := admin.prepareMember(ctx, trust, settings, keys, member); next != nil || !errors.Is(err, ErrAccountRevision) {
				t.Fatal("replacement offered after enrollment", err)
			}
			page, err := admin.AdminInventory(ctx, AdminInventoryRequest{Kind: "invitations"})
			if err != nil || page == nil {
				t.Fatal("member invitation inventory unavailable", err)
			}
			status := map[uuid.UUID]string{}
			for _, item := range page.Entries {
				if item.Login == member.Login && item.Name == member.Name {
					status[item.ID] = item.Status
				}
			}
			if status[draft.invitation.Enrollment.Context.InviteID] != "superseded" || status[replacement.invitation.Enrollment.Context.InviteID] != "active" {
				t.Fatal("unexpected member invitation history", status)
			}
		})
}
