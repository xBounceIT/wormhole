package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const maxBrowserBookmarkURLBytes = 8192

type browserBookmark struct {
	URL            string `json:"url,omitempty"`
	TunnelConfigID string `json:"tunnelConfigId,omitempty"`
	Unavailable    bool   `json:"unavailable,omitempty"`
}

type savedBrowserBookmark struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
}

type browserBookmarkRequest struct {
	OwnerID        string `json:"ownerId"`
	Remove         bool   `json:"remove"`
	ID             string `json:"id"`
	Name           string `json:"name"`
	URL            string `json:"url"`
	ParentID       string `json:"parentId"`
	TunnelConfigID string `json:"tunnelConfigId"`
}

// Scope legacy certificate exceptions without changing how the connection inherits settings.
// Already applied 0022 databases retain their original rows and their recorded trust scope.
func scopeLegacyBrowserTrust(ctx context.Context, connection *sql.Conn) error {
	nodes, err := queryWebNodes(ctx, connection, workspaceQuotedIdentifier)
	if err != nil {
		return err
	}
	for _, node := range nodes {
		if node.Kind != workspaceNodeConnection || node.BookmarkOrigin.Valid {
			continue
		}
		protocol, err := resolvedProtocolForWebNode(node, nodes)
		if err != nil || !protocol.Valid || (protocol.Int64 != 3 && protocol.Int64 != 4) {
			continue
		}
		origin := ""
		if target, err := resolveWebTargetFromNodes(node, nodes); err == nil {
			origin = browserBookmarkOrigin(target)
		}
		if _, err := connection.ExecContext(ctx, `
UPDATE Nodes SET BrowserBookmarkOrigin = ? WHERE Id = ?;`,
			origin, node.ID); err != nil {
			return err
		}
	}
	return nil
}

func scopeNewBrowserTrust(tx *sql.Tx, id string) error {
	nodes, err := queryWebNodes(context.Background(), tx, workspaceQuotedIdentifier)
	if err != nil {
		return err
	}
	stored := nodes[id]
	if stored == nil {
		return errors.New("Browser connection was not found.")
	}
	leaf := *stored
	// A missing VPN definition must not change the origin of the trust setting.
	// Only this lookup bypasses route resolution. Browser opens still resolve the VPN.
	leaf.TunnelEnabled = sql.NullInt64{Valid: true}
	var origin string
	if target, err := resolveWebTargetFromNodes(&leaf, nodes); err == nil {
		origin = browserBookmarkOrigin(target)
	}
	_, err = tx.Exec("UPDATE Nodes SET BrowserBookmarkOrigin = ? WHERE Id = ?;", origin, leaf.ID)
	return err
}

func browserBookmarkOrigin(target webTargetResponse) string {
	origin, _ := buildWebURL(target.Protocol, strings.ToLower(target.Host), target.Port)
	return origin
}

func parseBrowserBookmarkURL(raw string) (webTargetResponse, error) {
	invalid := errors.New("Enter an HTTP or HTTPS bookmark URL without credentials.")
	raw = strings.TrimSpace(raw)
	if len(raw) > maxBrowserBookmarkURLBytes || strings.Contains(raw, "\\") || strings.ContainsFunc(raw, unicode.IsControl) {
		return webTargetResponse{}, invalid
	}
	address, err := url.Parse(raw)
	if err != nil || address.User != nil || address.Opaque != "" || address.Hostname() == "" ||
		(address.Scheme != "http" && address.Scheme != "https") {
		return webTargetResponse{}, invalid
	}
	// Match the workspace's persisted browser path policy. Query strings and
	// fragments may contain authorization data and never go into a bookmark.
	address.RawQuery, address.Fragment, address.RawFragment, address.ForceQuery = "", "", "", false
	target, err := resolveDirectWebTarget(webTargetRequest{Address: address.String(), Protocol: address.Scheme})
	if err != nil {
		return webTargetResponse{}, invalid
	}
	target.path = address.EscapedPath()
	if target.path == "" {
		target.path = "/"
	}
	return target, nil
}

func saveBrowserBookmark(databasePath string, request browserBookmarkRequest) (string, bool, error) {
	if request.OwnerID != "" {
		id, err := changeConnectionBrowserBookmark(databasePath, request)
		return id, false, err
	}
	if request.Remove {
		return "", false, errors.New("A Browser connection is required to remove a bookmark.")
	}
	name := strings.TrimSpace(request.Name)
	if !validBrowserBookmarkName(name) {
		return "", false, errors.New("Enter a bookmark name of up to 256 characters.")
	}
	var target webTargetResponse
	if request.ID == "" || request.URL != "" {
		var err error
		target, err = parseBrowserBookmarkURL(request.URL)
		if err != nil {
			return "", false, err
		}
	}
	if request.ID == "" {
		tunneled := request.TunnelConfigID != ""
		id, err := createWorkspaceNode(databasePath, workspaceNodeWriteRequest{
			ParentID: request.ParentID, Kind: "connection", Name: name, Protocol: target.Protocol,
			Host: target.Host, Port: target.Port, httpPath: target.path,
			TunnelEnabled: &tunneled, TunnelConfigID: request.TunnelConfigID,
			CredentialMode: 1,
		})
		return id, false, err
	}
	if request.ParentID != "" || request.TunnelConfigID != "" {
		return "", false, errors.New("Bookmark edit cannot change its folder or VPN route.")
	}
	id, err := normalizeWorkspaceNodeID(request.ID)
	if err != nil {
		return "", false, err
	}
	release, err := acquireTunnelReferenceMutationLock(databasePath)
	if err != nil {
		return "", false, err
	}
	defer release()
	database, err := openDatabase(databasePath, false)
	if err != nil {
		return "", false, err
	}
	defer database.Close()
	tx, err := database.Begin()
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()
	nodes, err := queryWebNodes(context.Background(), tx, workspaceQuotedIdentifier)
	if err != nil {
		return "", false, err
	}
	node := nodes[id]
	if node == nil || node.Kind != workspaceNodeConnection {
		return "", false, errors.New("Browser bookmark was not found.")
	}
	protocol, err := resolvedProtocolForWebNode(node, nodes)
	if err != nil || !protocol.Valid || (protocol.Int64 != 3 && protocol.Int64 != 4) {
		return "", false, errors.New("Browser bookmark was not found.")
	}
	previous, previousErr := resolveWebTargetFromNodes(node, nodes)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if request.URL == "" || (previousErr == nil && previous.URL == target.URL) {
		// Editing the label leaves inherited port, path and host settings intact.
		_, err = tx.Exec("UPDATE Nodes SET Name = ?, UpdatedAt = ? WHERE Id = ?;", name, now, node.ID)
	} else {
		previousOrigin := nullableString(node.BookmarkOrigin)
		if !node.BookmarkOrigin.Valid && previousErr == nil {
			previousOrigin = browserBookmarkOrigin(previous)
		}
		keepTrust := previousErr == nil && previous.IgnoreCertErrors && previousOrigin == browserBookmarkOrigin(target)
		newProtocol, _ := workspaceProtocolValue(target.Protocol)
		_, err = tx.Exec(`
UPDATE Nodes SET Name = ?, Protocol = ?, Host = ?, Port = ?, HttpPath = ?,
    BrowserBookmarkOrigin = ?, HttpIgnoreCertErrors = ?, UpdatedAt = ?
WHERE Id = ?;`, name, newProtocol, target.Host, target.Port, target.path, previousOrigin, keepTrust, now, node.ID)
	}
	if err != nil {
		return "", false, err
	}
	originChanged := request.URL != "" && (previousErr != nil || browserBookmarkOrigin(previous) != browserBookmarkOrigin(target))
	return node.ID, originChanged, tx.Commit()
}

const maxConnectionBrowserBookmarks = 256

func validBrowserBookmarkName(name string) bool {
	return name != "" && utf8.RuneCountInString(name) <= 256 && !strings.ContainsFunc(name, unicode.IsControl)
}

func decodeBrowserBookmarks(value sql.NullString) ([]savedBrowserBookmark, error) {
	if !value.Valid {
		return nil, nil
	}
	var bookmarks []savedBrowserBookmark
	if err := json.Unmarshal([]byte(value.String), &bookmarks); err != nil {
		return nil, errors.New("Could not read the connection's Browser bookmarks.")
	}
	return bookmarks, nil
}

func changeConnectionBrowserBookmark(databasePath string, request browserBookmarkRequest) (string, error) {
	if request.ParentID != "" || request.TunnelConfigID != "" || (request.Remove && request.ID == "") {
		return "", errors.New("Bookmarks use their Browser connection's VPN route.")
	}
	ownerID, err := normalizeWorkspaceNodeID(request.OwnerID)
	if err != nil {
		return "", err
	}

	release, err := acquireTunnelReferenceMutationLock(databasePath)
	if err != nil {
		return "", err
	}
	defer release()
	database, err := openDatabase(databasePath, false)
	if err != nil {
		return "", err
	}
	defer database.Close()
	tx, err := database.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	nodes, err := queryWebNodes(context.Background(), tx, workspaceQuotedIdentifier)
	if err != nil {
		return "", err
	}
	owner := nodes[ownerID]
	if owner == nil || owner.Kind != workspaceNodeConnection {
		return "", errors.New("Browser connection was not found.")
	}
	protocol, err := resolvedProtocolForWebNode(owner, nodes)
	if err != nil || !protocol.Valid || (protocol.Int64 != 3 && protocol.Int64 != 4) {
		return "", errors.New("Browser connection was not found.")
	}
	var value sql.NullString
	if err := tx.QueryRow("SELECT BrowserBookmarks FROM Nodes WHERE Id = ?;", owner.ID).Scan(&value); err != nil {
		return "", err
	}
	bookmarks, err := decodeBrowserBookmarks(value)
	if err != nil {
		return "", err
	}
	id := request.ID
	index := len(bookmarks)
	if id != "" {
		for i, bookmark := range bookmarks {
			if bookmark.ID == id {
				index = i
				break
			}
		}
		if index == len(bookmarks) {
			return "", errors.New("Browser bookmark was not found in this connection.")
		}
	}
	if request.Remove {
		bookmarks = append(bookmarks[:index], bookmarks[index+1:]...)
	} else {
		name := strings.TrimSpace(request.Name)
		if !validBrowserBookmarkName(name) {
			return "", errors.New("Enter a bookmark name of up to 256 characters.")
		}
		var address string
		if id != "" && request.URL == "" {
			address = bookmarks[index].URL
		} else {
			target, err := parseBrowserBookmarkURL(request.URL)
			if err != nil {
				return "", err
			}
			address = target.URL
		}
		if id == "" {
			if len(bookmarks) >= maxConnectionBrowserBookmarks {
				return "", errors.New("This Browser connection has reached its bookmark limit.")
			}
			id, err = newCredentialID()
			if err != nil {
				return "", err
			}
			bookmarks = append(bookmarks, savedBrowserBookmark{})
		}
		bookmarks[index] = savedBrowserBookmark{ID: id, Name: name, URL: address}
	}
	encoded, err := json.Marshal(bookmarks)
	if err != nil {
		return "", err
	}
	if _, err := tx.Exec("UPDATE Nodes SET BrowserBookmarks = ? WHERE Id = ?;", string(encoded), owner.ID); err != nil {
		return "", err
	}
	return id, tx.Commit()
}
