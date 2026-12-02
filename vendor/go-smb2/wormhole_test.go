package smb2

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/cloudsoda/go-smb2/internal/erref"
	"github.com/cloudsoda/go-smb2/internal/smb2"
	"github.com/stretchr/testify/require"
)

// A negotiated in-memory peer records the actual SMB requests. Authentication
// and signing remain in the unchanged upstream implementation.
type wormholePeer struct {
	responses    chan []byte
	closed       chan struct{}
	once         sync.Once
	next         []byte
	mu           sync.Mutex
	requests     [][]byte
	ignoreClose  bool
	rejectRename bool
	openAccess   uint32 // sharing required by an existing sync-provider handle
	busyCreates  int
	busyRenames  int
}

func (peer *wormholePeer) Write(packet []byte) (int, error) {
	request := smb2.PacketCodec(packet)
	peer.mu.Lock()
	peer.requests = append(peer.requests, append([]byte(nil), packet...))
	peer.mu.Unlock()
	var response smb2.Packet
	var status erref.NtStatus
	timestamp := &smb2.Filetime{}
	switch request.Command() {
	case smb2.SMB2_CREATE:
		response = &smb2.CreateResponse{FileAttributes: smb2.FILE_ATTRIBUTE_NORMAL, FileId: &smb2.FileId{}, CreationTime: timestamp, LastAccessTime: timestamp, LastWriteTime: timestamp, ChangeTime: timestamp}
		create := smb2.CreateRequestDecoder(request.Data())
		if create.ShareAccess()&peer.openAccess != peer.openAccess {
			status = erref.STATUS_SHARING_VIOLATION
		} else if create.DesiredAccess() == smb2.DELETE && peer.busyCreates > 0 {
			peer.busyCreates--
			status = erref.STATUS_SHARING_VIOLATION
		}
	case smb2.SMB2_SET_INFO:
		response = &smb2.SetInfoResponse{}
		if peer.rejectRename {
			status = erref.STATUS_OBJECT_NAME_COLLISION
		} else if peer.busyRenames > 0 {
			peer.busyRenames--
			status = erref.STATUS_SHARING_VIOLATION
		}
	case smb2.SMB2_QUERY_DIRECTORY:
		query := smb2.QueryDirectoryRequestDecoder(request.Data())
		status = erref.STATUS_NO_MORE_FILES
		if query.OutputBufferLength() > uint32(request.CreditCharge())*singleCreditMaxPayloadSize {
			status = erref.STATUS_INVALID_PARAMETER
		}
	case smb2.SMB2_CLOSE:
		if peer.ignoreClose {
			return len(packet), nil
		}
		response = &smb2.CloseResponse{CreationTime: timestamp, LastAccessTime: timestamp, LastWriteTime: timestamp, ChangeTime: timestamp}
	case smb2.SMB2_CANCEL:
		return len(packet), nil
	default:
		return 0, os.ErrInvalid
	}
	if status != 0 {
		response = &smb2.ErrorResponse{}
	}
	*response.Header() = smb2.PacketHeader{Command: request.Command(), Status: uint32(status), Flags: 1, CreditCharge: 1, CreditRequestResponse: 1, MessageId: request.MessageId(), TreeId: request.TreeId(), SessionId: request.SessionId()}
	data := make([]byte, response.Size())
	response.Encode(data)
	select {
	case peer.responses <- data:
		return len(packet), nil
	case <-peer.closed:
		return 0, net.ErrClosed
	}
}
func (peer *wormholePeer) ReadSize() (int, error) {
	select {
	case peer.next = <-peer.responses:
		return len(peer.next), nil
	case <-peer.closed:
		return 0, net.ErrClosed
	}
}
func (peer *wormholePeer) Read(data []byte) (int, error) {
	n := copy(data, peer.next)
	peer.next = peer.next[n:]
	return n, nil
}
func (peer *wormholePeer) Close() error { peer.once.Do(func() { close(peer.closed) }); return nil }
func (peer *wormholePeer) packets(command uint16) [][]byte {
	peer.mu.Lock()
	defer peer.mu.Unlock()
	var packets [][]byte
	for _, packet := range peer.requests {
		if smb2.PacketCodec(packet).Command() == command {
			packets = append(packets, packet)
		}
	}
	return packets
}
func newWormholeShare(t *testing.T) (*Share, *wormholePeer) {
	t.Helper()
	peer := &wormholePeer{responses: make(chan []byte, 32), closed: make(chan struct{})}
	connection := newTestConn(peer)
	share := &Share{treeConn: &treeConn{session: &session{conn: connection}}, ctx: context.Background()}
	t.Cleanup(func() {
		_ = peer.Close()
		select {
		case <-connection.wdone:
		case <-time.After(time.Second):
			t.Error("SMB peer did not stop")
		}
	})
	return share, peer
}

func TestWormholeAtomicRenameUsesNativeCollisionFlag(t *testing.T) {
	for _, replace := range []bool{false, true} {
		share, peer := newWormholeShare(t)
		var err error
		if replace {
			err = share.Rename("source", "target")
		} else {
			err = share.RenameNoReplace("source", "target")
		}
		require.NoError(t, err)
		packets := peer.packets(smb2.SMB2_SET_INFO)
		require.Len(t, packets, 1)
		offset := binary.LittleEndian.Uint16(packets[0][72:74])
		want := byte(0)
		if replace {
			want = 1
		}
		require.Equal(t, want, packets[0][offset], "ReplaceIfExists must be enforced by the server")
		require.Len(t, peer.packets(smb2.SMB2_CLOSE), 1)
	}
	share, _ := newWormholeShare(t)
	require.Error(t, share.RenameNoReplace(`\source`, "target"))
	require.Error(t, share.RenameNoReplace("source", `\target`))
}

func TestWormholeCleanupClosesUsingIndependentContext(t *testing.T) {
	share, peer := newWormholeShare(t)
	ctx, cancel := context.WithCancel(context.Background())
	file, err := share.WithContext(ctx).OpenFile("file", os.O_WRONLY, 0o600)
	require.NoError(t, err)
	cancel()
	require.ErrorIs(t, file.Close(), context.Canceled)
	require.Empty(t, peer.packets(smb2.SMB2_CLOSE))
	cleanup, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	require.NoError(t, file.CloseContext(cleanup))
	require.Len(t, peer.packets(smb2.SMB2_CLOSE), 1)
	require.ErrorIs(t, file.CloseContext(cleanup), os.ErrInvalid)
	var missing *File
	require.ErrorIs(t, missing.CloseContext(cleanup), os.ErrInvalid)
	require.ErrorIs(t, missing.close(), os.ErrInvalid)
}

func TestWormholeCleanupContextIsBounded(t *testing.T) {
	share, peer := newWormholeShare(t)
	file, err := share.OpenFile("file", os.O_WRONLY, 0o600)
	require.NoError(t, err)
	peer.ignoreClose = true
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, file.CloseContext(ctx), context.DeadlineExceeded)
	require.Len(t, peer.packets(smb2.SMB2_CLOSE), 1)
}

func TestWormholeServerCollisionPreservesErrorAndClosesHandle(t *testing.T) {
	share, peer := newWormholeShare(t)
	peer.rejectRename = true
	err := share.RenameNoReplace("source", "target")
	require.Error(t, err)
	require.True(t, os.IsExist(err), err)
	require.Len(t, peer.packets(smb2.SMB2_SET_INFO), 1)
	require.Len(t, peer.packets(smb2.SMB2_CLOSE), 1)
}

func TestWormholeSaveWhileProviderIsSyncing(t *testing.T) {
	share, peer := newWormholeShare(t)
	peer.openAccess = smb2.FILE_SHARE_READ | smb2.FILE_SHARE_WRITE | smb2.FILE_SHARE_DELETE
	_, err := share.Lstat("OneDrive")
	require.NoError(t, err)
	require.NoError(t, share.Mkdir(`OneDrive\reports`, 0o755))
	file, err := share.OpenFile(`OneDrive\reports\stage`, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	require.NoError(t, file.Close())
	peer.busyCreates, peer.busyRenames = 1, 1
	require.NoError(t, share.RenameNoReplace(`OneDrive\reports\stage`, `OneDrive\reports\final`))
	packets := peer.packets(smb2.SMB2_SET_INFO)
	require.Len(t, packets, 2)
	for _, packet := range packets {
		offset := binary.LittleEndian.Uint16(packet[72:74])
		require.Zero(t, packet[offset], "every attempt must preserve the no-replace decision")
	}
	require.NoError(t, share.Remove(`OneDrive\reports\final`))
}

func TestWormholeRenameStopsOnPersistentSharingViolation(t *testing.T) {
	share, peer := newWormholeShare(t)
	peer.busyRenames = 100
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- share.WithContext(ctx).Rename("stage", "final") }()
	require.Eventually(t, func() bool { return len(peer.packets(smb2.SMB2_SET_INFO)) > 0 }, time.Second, time.Millisecond)
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(3 * time.Second):
		t.Fatal("rename did not finish after cancellation")
	}
	require.Len(t, peer.packets(smb2.SMB2_CLOSE), 1)
}

func TestWormholeListsDirectoryWithOneAvailableCredit(t *testing.T) {
	share, peer := newWormholeShare(t)
	file, err := share.Open("folder")
	require.NoError(t, err)
	defer file.Close()
	entries, err := file.Readdir(-1)
	require.NoError(t, err)
	require.Empty(t, entries)
	require.Len(t, peer.packets(smb2.SMB2_QUERY_DIRECTORY), 1)
}

func TestWormholePermanentSharingViolationReturnsServerError(t *testing.T) {
	share, peer := newWormholeShare(t)
	peer.busyRenames = 100
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := share.WithContext(ctx).RenameNoReplace("stage", "final")
	var response *ResponseError
	require.ErrorAs(t, err, &response)
	require.Equal(t, erref.STATUS_SHARING_VIOLATION, erref.NtStatus(response.Code))
	require.Len(t, peer.packets(smb2.SMB2_CLOSE), 1)
}
