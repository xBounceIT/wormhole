package sharedpg

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/xBounceIT/wormhole/tools/wormhole-backend/internal/permissions"
	"github.com/xBounceIT/wormhole/tools/wormhole-backend/internal/vault"
)

func TestTypedTreeIntegerParsersRejectOverflowAndNonCanonical(t *testing.T) {
	t.Run("treeUint32", func(t *testing.T) {
		if v, ok := treeUint32([]byte("1"), 1, math.MaxInt32); !ok || v != 1 {
			t.Fatalf("expected 1, got (%d, %v)", v, ok)
		}
		if v, ok := treeUint32([]byte("2147483647"), 1, math.MaxInt32); !ok || v != math.MaxInt32 {
			t.Fatalf("expected MaxInt32, got (%d, %v)", v, ok)
		}
		if v, ok := treeUint32([]byte("4294967295"), 0, math.MaxUint32); !ok || v != math.MaxUint32 {
			t.Fatalf("expected MaxUint32, got (%d, %v)", v, ok)
		}
		for _, bad := range []string{"", "0", "-1", "01", "+1", " 1", "2147483648", "4294967296", "18446744073709551615", "99999999999999999999", "abc"} {
			if v, ok := treeUint32([]byte(bad), 1, math.MaxInt32); ok || v != 0 {
				t.Fatalf("treeUint32(%q) accepted as %d", bad, v)
			}
		}
		if _, ok := treeUint32([]byte("4294967296"), 0, math.MaxUint32); ok {
			t.Fatal("treeUint32 accepted MaxUint32+1")
		}
	})

	t.Run("treeUint8", func(t *testing.T) {
		if v, ok := treeUint8([]byte("1"), 1, uint8(permissions.All)); !ok || v != 1 {
			t.Fatalf("expected 1, got (%d, %v)", v, ok)
		}
		if v, ok := treeUint8([]byte("255"), 0, math.MaxUint8); !ok || v != math.MaxUint8 {
			t.Fatalf("expected MaxUint8, got (%d, %v)", v, ok)
		}
		for _, bad := range []string{"", "0", "-1", "01", "+1", "32", "256", "65536", "4294967296", "abc"} {
			if v, ok := treeUint8([]byte(bad), 1, uint8(permissions.All)); ok || v != 0 {
				t.Fatalf("treeUint8(%q) accepted as %d", bad, v)
			}
		}
		if _, ok := treeUint8([]byte("256"), 0, math.MaxUint8); ok {
			t.Fatal("treeUint8 accepted MaxUint8+1")
		}
	})

	t.Run("treeInt32", func(t *testing.T) {
		if v, ok := treeInt32([]byte("1"), 1, math.MaxInt32); !ok || v != 1 {
			t.Fatalf("expected 1, got (%d, %v)", v, ok)
		}
		if v, ok := treeInt32([]byte("2147483647"), 1, math.MaxInt32); !ok || v != math.MaxInt32 {
			t.Fatalf("expected MaxInt32, got (%d, %v)", v, ok)
		}
		for _, bad := range []string{"", "0", "-1", "-0", "01", "+1", "2147483648", "-2147483649", "9223372036854775807", "abc"} {
			if v, ok := treeInt32([]byte(bad), 1, math.MaxInt32); ok || v != 0 {
				t.Fatalf("treeInt32(%q) accepted as %d", bad, v)
			}
		}
	})

	t.Run("treeInt", func(t *testing.T) {
		if v, ok := treeInt([]byte("0"), 0, 4096); !ok || v != 0 {
			t.Fatalf("expected 0, got (%d, %v)", v, ok)
		}
		if v, ok := treeInt([]byte("4096"), 0, 4096); !ok || v != 4096 {
			t.Fatalf("expected 4096, got (%d, %v)", v, ok)
		}
		for _, bad := range []string{"", "-1", "-0", "01", "+1", "4097", "2147483648", "9223372036854775807", "abc"} {
			if v, ok := treeInt([]byte(bad), 0, 4096); ok || v != 0 {
				t.Fatalf("treeInt(%q) accepted as %d", bad, v)
			}
		}
		if _, ok := treeInt([]byte("2147483648"), 0, math.MaxInt); ok {
			t.Fatal("treeInt accepted value above MaxInt32")
		}
	})

	t.Run("treeInt64", func(t *testing.T) {
		if v, ok := treeInt64([]byte("1"), 1, math.MaxInt64); !ok || v != 1 {
			t.Fatalf("expected 1, got (%d, %v)", v, ok)
		}
		if v, ok := treeInt64([]byte("9223372036854775807"), 1, math.MaxInt64); !ok || v != math.MaxInt64 {
			t.Fatalf("expected MaxInt64, got (%d, %v)", v, ok)
		}
		for _, bad := range []string{"", "0", "-1", "-0", "01", "+1", "9223372036854775808", "18446744073709551615", "abc"} {
			if v, ok := treeInt64([]byte(bad), 1, math.MaxInt64); ok || v != 0 {
				t.Fatalf("treeInt64(%q) accepted as %d", bad, v)
			}
		}
	})
}

func TestIntegerOverflowRejectedByParsers(t *testing.T) {
	id := uuid.MustParse(treeFirstID)

	t.Run("accountKeysVersionOverflow", func(t *testing.T) {
		for _, col := range []int{3, 5} {
			for _, bad := range []string{"2147483648", "4294967296", "18446744073709551615"} {
				rows := accountKeyRows()
				rows[0][col] = []byte(bad)
				if _, err := parseAccountKeys(rows, admissionRequest(), 1); !errors.Is(err, ErrAdmissionResponse) {
					t.Fatalf("col %d accepted %s: %v", col, bad, err)
				}
			}
		}
	})

	t.Run("adminNodeGrantMaskOverflow", func(t *testing.T) {
		request := AdminNodeGrantRequest{NodeID: id.String(), NodeRevision: "1", Kind: "group"}
		for _, mask := range []string{"32", "256", "4294967296", "-1"} {
			raw := `[["` + id.String() + `","Group","` + mask + `","1"]]`
			if _, err := parseAdminNodeGrantPage([][]byte{[]byte("1"), []byte("0"), []byte(raw)}, request); !errors.Is(err, ErrAdmissionResponse) {
				t.Fatalf("mask %s accepted: %v", mask, err)
			}
		}
	})

	t.Run("admissionAPIOverflow", func(t *testing.T) {
		for _, col := range []int{5, 6} {
			for _, bad := range []string{"2147483648", "4294967296", "9223372036854775808"} {
				rows := admissionRows()
				rows[0][col] = []byte(bad)
				if _, err := parseAdmission(rows, admissionRequest()); !errors.Is(err, ErrAdmissionResponse) {
					t.Fatalf("col %d accepted %s: %v", col, bad, err)
				}
			}
		}
	})

	t.Run("sessionChallengeOverflow", func(t *testing.T) {
		nonce := NewSessionProofNonce()
		commitment := sha256.Sum256(NewSessionProofNonce())
		for _, tc := range []struct {
			col   int
			value string
		}{
			{4, "2147483648"},
			{4, "4294967296"},
			{5, "9223372036854775808"},
			{8, "2147483648"},
			{8, "4294967296"},
		} {
			rows := challengeRows()
			rows[0][tc.col] = []byte(tc.value)
			if tc.col == 4 {
				rows[0][9] = []byte(tc.value)
			}
			if _, err := parseSessionChallenge(rows, admissionRequest(), nonce, commitment); !errors.Is(err, ErrAdmissionResponse) {
				t.Fatalf("col %d accepted %s: %v", tc.col, tc.value, err)
			}
		}
	})

	t.Run("releaseKeyRefAndOrgCopyOverflow", func(t *testing.T) {
		for _, bad := range []string{"0", "2147483648", "4294967296", "18446744073709551615"} {
			if _, err := releaseKeyRef([][]byte{[]byte(id.String()), []byte(bad)}, 0); !errors.Is(err, ErrAdmissionResponse) {
				t.Fatalf("releaseKeyRef accepted %s: %v", bad, err)
			}
			row := [][]byte{
				[]byte(id.String()),
				[]byte(bad),
				[]byte(strings.Repeat("aa", 32)),
				[]byte(strings.Repeat("bb", 48)),
				[]byte(strings.Repeat("cc", 64)),
			}
			if _, _, err := parseServerCAOrgCopy(row); !errors.Is(err, ErrAdmissionResponse) {
				t.Fatalf("parseServerCAOrgCopy accepted %s: %v", bad, err)
			}
		}
	})

	t.Run("suspensionReceiptRevisionOverflow", func(t *testing.T) {
		public, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		pin := vault.UserKeyTrust{WorkspaceID: uuid.New(), UserID: uuid.New(), Signer: vault.KeyRef{ID: uuid.New(), Version: 1}, Organisation: public}
		actor, target := uuid.New(), uuid.New()
		sig := hex.AppendEncode(nil, make([]byte, ed25519.SignatureSize))
		for _, bad := range []string{"1", "-1", "9223372036854775808", "18446744073709551615"} {
			rows := [][][]byte{{[]byte(actor.String()), []byte(target.String()), []byte(bad), sig}}
			if _, err := verifySuspensionReceipts(rows, pin, 7, uuid.Nil); !errors.Is(err, ErrAdmissionResponse) {
				t.Fatalf("verifySuspensionReceipts accepted %s: %v", bad, err)
			}
		}
	})

	t.Run("useIntentExpiryOverflow", func(t *testing.T) {
		for _, bad := range []string{"0", "-1", "9223372036854775808", "18446744073709551615"} {
			rows := useIntentRows()
			rows[0][7] = []byte(bad)
			if _, err := parseUseIntent(rows, admissionRequest(), id); !errors.Is(err, ErrAdmissionResponse) {
				t.Fatalf("parseUseIntent accepted %s: %v", bad, err)
			}
		}
	})

	t.Run("memberRotationPendingOverflow", func(t *testing.T) {
		var trust TrustState
		req := GroupMemberRotationRequest{GroupID: uuid.New(), JobID: uuid.New(), Revision: 2}
		for _, bad := range []string{"-1", "4097", "2147483648", "4294967296"} {
			reply := GroupMemberRotationReply{Status: "rotated"}
			if err := acceptMemberRotationResult(&trust, req, &reply, []byte(`{}`), []byte(bad)); !errors.Is(err, ErrAdmissionResponse) {
				t.Fatalf("acceptMemberRotationResult accepted pending=%s: %v", bad, err)
			}
		}
	})

	t.Run("advanceGroupKeyRevisionOverflow", func(t *testing.T) {
		group := uuid.New()
		trust := TrustState{
			Catalog: map[string]CatalogFloor{
				"group-key/" + group.String(): {Revision: math.MaxUint32 + 1, Digest: bytes.Repeat([]byte{1}, sha256.Size)},
			},
		}
		if _, err := trust.AdvanceGroupKey(group, vault.GroupKeyManifest{}); !errors.Is(err, ErrTrustState) {
			t.Fatalf("AdvanceGroupKey accepted overflowing catalog revision: %v", err)
		}
	})
}

func TestCheckpointAllocationBounds(t *testing.T) {
	t.Run("adminRecoveryCheckpointRejectsInvalidSizes", func(t *testing.T) {
		target := WorkspaceRecoveryTarget{WorkspaceID: uuid.New(), Database: "vault", DeployerRole: "deployer"}
		encryption := vault.KeyRef{ID: uuid.New(), Version: 1}
		for _, tc := range []struct {
			name       string
			wire       []byte
			inviteCode []byte
		}{
			{"short-invite-code", []byte(`{"version":1}`), make([]byte, vault.InviteCodeBytes-1)},
			{"long-invite-code", []byte(`{"version":1}`), make([]byte, vault.InviteCodeBytes+1)},
			{"empty-wire", nil, make([]byte, vault.InviteCodeBytes)},
			{"oversized-wire", make([]byte, maxAdminRecoveryWire+1), make([]byte, vault.InviteCodeBytes)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if sealed, err := sealAdminRecoveryCheckpoint(target, nil, encryption, nil, tc.wire, tc.inviteCode); sealed != nil || !errors.Is(err, vault.ErrFormat) {
					t.Fatalf("sealAdminRecoveryCheckpoint(%s) = (%d bytes, %v), want vault.ErrFormat", tc.name, len(sealed), err)
				}
			})
		}
	})

	t.Run("bootstrapCheckpointSealRejectsOversizedRecord", func(t *testing.T) {
		oversized := make([]byte, MaxWorkspaceBootstrapCheckpointBytes-bootstrapFactorsEnd+1)
		oversized[0] = '"'
		for i := 1; i < len(oversized)-1; i++ {
			oversized[i] = 'a'
		}
		oversized[len(oversized)-1] = '"'
		checkpoint := &WorkspaceBootstrapCheckpoint{
			scope: WorkspaceBootstrapScope{WorkspaceID: uuid.New(), RoleTag: "testscope", PlanDigest: sha256.Sum256([]byte("plan"))},
			slot:  vault.Slot{ID: uuid.NewString()},
			key:   bytes.Repeat([]byte{9}, 32),
			data:  workspaceBootstrapCheckpointData{Wire: json.RawMessage(oversized)},
			phase: bootstrapPrepared,
			code:  make([]byte, vault.InviteCodeBytes),
		}
		defer checkpoint.Close()
		if raw, err := checkpoint.Seal(); raw != nil || !errors.Is(err, vault.ErrFormat) {
			t.Fatalf("Seal() with oversized record = (%d bytes, %v), want vault.ErrFormat", len(raw), err)
		}
	})
}
