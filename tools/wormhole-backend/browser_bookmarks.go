package main

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type browserBookmark struct {
	URL            string `json:"url,omitempty"`
	TunnelConfigID string `json:"tunnelConfigId,omitempty"`
	Unavailable    bool   `json:"unavailable,omitempty"`
}

type browserBookmarkRequest struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	URL            string `json:"url"`
	ParentID       string `json:"parentId"`
	TunnelConfigID string `json:"tunnelConfigId"`
}

// Bookmark entries use their original Nodes rows so tree order, references, notes and
// protected credential associations survive the upgrade. Freeze the effective protocol
// and record the original origin without rewriting the legacy URL or VPN settings.
func migrateBrowserBookmarks(ctx context.Context, connection *sql.Conn) error {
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
UPDATE Nodes SET Protocol = ?, BrowserBookmarkOrigin = ? WHERE Id = ?;`,
			protocol.Int64, origin, node.ID); err != nil {
			return err
		}
	}
	return nil
}

func browserBookmarkOrigin(target webTargetResponse) string {
	origin, _ := buildWebURL(target.Protocol, strings.ToLower(target.Host), target.Port)
	return origin
}

func parseBrowserBookmarkURL(raw string) (webTargetResponse, error) {
	invalid := errors.New("Enter an HTTP or HTTPS bookmark URL without credentials.")
	raw = strings.TrimSpace(raw)
	if len(raw) > 8192 || strings.Contains(raw, "\\") || strings.ContainsFunc(raw, unicode.IsControl) {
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
	name := strings.TrimSpace(request.Name)
	if name == "" || utf8.RuneCountInString(name) > 256 || strings.ContainsFunc(name, unicode.IsControl) {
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
