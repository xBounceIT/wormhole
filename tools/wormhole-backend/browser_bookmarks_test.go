package main

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

func TestBrowserBookmarkUpgradeRollsBackAndPreservesLegacyNodes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upgrade.db")
	if err := ensureElectronWorkspaceSchema(path); err != nil {
		t.Fatal(err)
	}
	database, err := openDatabase(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	exec := func(statement string) {
		t.Helper()
		if _, err := database.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	exec(`
ALTER TABLE Nodes DROP COLUMN BrowserBookmarkOrigin;
DELETE FROM __migration_history WHERE Id = '0022_browser_bookmarks';
INSERT INTO Nodes (Id, ParentId, Name, Kind, SortOrder, Protocol, Host, Port, HttpPath,
                   TunnelEnabled, TunnelConfigId, HttpIgnoreCertErrors, CredentialId, Notes, CreatedAt, UpdatedAt)
VALUES
('folder', NULL, 'Appliances', 0, 0, 4, 'Appliance.test', 9443, '/admin', 1, 'f726bb6e-a599-4409-ae8a-04c21bb664fe', 1, NULL, NULL, 'created', 'updated'),
('strict', 'folder', 'Strict', 1, 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'created', 'updated'),
('legacy', 'folder', 'Appliance', 1, 1, NULL, NULL, NULL, '/console/%2F', NULL, NULL, 1, 'reference', 'legacy notes', 'created', 'updated'),
('broken', 'folder', 'Needs repair', 1, 2, 4, 'user:demo@example.test', NULL, NULL, NULL, NULL, 1, NULL, NULL, 'created', 'updated'),
('ssh', 'folder', 'SSH', 1, 3, 0, 'shell.test', 2222, NULL, 0, NULL, NULL, NULL, NULL, 'created', 'updated');
CREATE TRIGGER stop_bookmark_migration BEFORE UPDATE ON Nodes WHEN OLD.Id = 'legacy'
BEGIN SELECT RAISE(ABORT, 'fixture migration interruption'); END;`)

	if err := ensureElectronWorkspaceSchema(path); err == nil {
		t.Fatal("expected interrupted migration to fail")
	}
	columns, err := tableColumns(database, "Nodes")
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := columns["BrowserBookmarkOrigin"]; exists {
		t.Fatal("failed migration left its column behind")
	}
	var markerCount int
	if err := database.QueryRow("SELECT count(*) FROM __migration_history WHERE Id = '0022_browser_bookmarks'").Scan(&markerCount); err != nil || markerCount != 0 {
		t.Fatalf("interrupted migration marker: %d, %v", markerCount, err)
	}
	exec("DROP TRIGGER stop_bookmark_migration;")
	for range 2 {
		if err := ensureElectronWorkspaceSchema(path); err != nil {
			t.Fatal(err)
		}
	}
	tree, err := loadTree(database)
	if err != nil {
		t.Fatal(err)
	}
	if len(tree) != 1 || len(tree[0].Children) != 4 {
		t.Fatalf("unexpected migrated tree: %+v", tree)
	}
	children := tree[0].Children
	if children[0].ID != "strict" || children[1].ID != "legacy" || children[2].ID != "broken" || children[3].ID != "ssh" {
		t.Fatal("legacy IDs or order changed")
	}
	bookmark := children[1].BrowserBookmark
	if bookmark == nil || bookmark.URL != "https://Appliance.test:9443/console/%2F" ||
		bookmark.TunnelConfigID != "f726bb6e-a599-4409-ae8a-04c21bb664fe" || bookmark.Unavailable {
		t.Fatalf("legacy bookmark = %+v", bookmark)
	}
	if children[2].BrowserBookmark == nil || !children[2].BrowserBookmark.Unavailable ||
		children[2].BrowserBookmark.URL != "" || children[2].Host != "" ||
		children[3].BrowserBookmark != nil || children[3].Protocol != "ssh" || children[3].Port != 2222 {
		t.Fatal("invalid bookmark or non-browser entry handled incorrectly")
	}
	var protocol sql.NullInt64
	if err := database.QueryRow("SELECT Protocol FROM Nodes WHERE Id = 'legacy'").Scan(&protocol); err != nil || protocol.Valid {
		t.Fatalf("direct upgrade changed inherited protocol: %v, %v", protocol, err)
	}
	var notes, reference, updated string
	if err := database.QueryRow("SELECT Notes, CredentialId, UpdatedAt FROM Nodes WHERE Id = 'legacy'").Scan(&notes, &reference, &updated); err != nil ||
		notes != "legacy notes" || reference != "reference" || updated != "updated" {
		t.Fatalf("legacy row metadata changed: %q %q %q, %v", notes, reference, updated, err)
	}
	resolve := func(id string) webTargetResponse {
		t.Helper()
		target, err := resolveWebTarget(path, webTargetRequest{NodeID: id})
		if err != nil {
			t.Fatal(err)
		}
		return target
	}
	if !resolve("legacy").IgnoreCertErrors || resolve("strict").IgnoreCertErrors {
		t.Fatal("leaf-specific legacy trust was lost or inherited")
	}
	exec("UPDATE Nodes SET Port = 10443 WHERE Id = 'folder';")
	if resolve("legacy").IgnoreCertErrors {
		t.Fatal("changing the effective port transferred a certificate exception")
	}
	if err := ensureElectronWorkspaceSchema(path); err != nil {
		t.Fatal(err)
	}
	if resolve("legacy").IgnoreCertErrors {
		t.Fatal("restarting widened the stored trust scope")
	}
}

func TestSaveBrowserBookmarkEditsWithoutChangingRouteOrLegacyAssociations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bookmarks.db")
	if err := ensureElectronWorkspaceSchema(path); err != nil {
		t.Fatal(err)
	}
	id, _, err := saveBrowserBookmark(path, browserBookmarkRequest{
		Name: "Demo", URL: "https://demo.test:9443/a%2Fb?sample=discard#fragment",
	})
	if err != nil {
		t.Fatal(err)
	}
	database, err := openDatabase(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, err := database.Exec(`
UPDATE Nodes SET HttpIgnoreCertErrors = 1, BrowserBookmarkOrigin = 'https://demo.test:9443/',
    TunnelEnabled = 1, TunnelConfigId = 'c41b1bb7-aab3-4ad3-98d4-0ddc42ecab8b',
    CredentialId = 'retained', Notes = 'keep this'
WHERE Id = ?;`, id); err != nil {
		t.Fatal(err)
	}
	resolve := func() webTargetResponse {
		t.Helper()
		target, err := resolveWebTarget(path, webTargetRequest{NodeID: id})
		if err != nil {
			t.Fatal(err)
		}
		return target
	}
	if got := resolve(); got.URL != "https://demo.test:9443/a%2Fb" || !got.IgnoreCertErrors {
		t.Fatalf("unexpected saved destination: %+v", got)
	}
	for _, invalid := range []string{"file:///tmp/demo", "https://user:password@demo.test/", "https://demo.test:0/", "https://demo.test:65536/"} {
		if _, _, err := saveBrowserBookmark(path, browserBookmarkRequest{ID: id, Name: "Demo", URL: invalid}); err == nil {
			t.Fatalf("accepted invalid bookmark URL %q", invalid)
		}
	}
	for _, test := range []struct {
		url     string
		changed bool
		trusted bool
	}{
		{"https://demo.test:9443/other", false, true},
		{"https://demo.test:9444/other", true, false},
		{"https://demo.test:9443/other", true, false},
	} {
		editedID, changed, err := saveBrowserBookmark(path, browserBookmarkRequest{ID: id, Name: "Renamed", URL: test.url})
		if err != nil || editedID != id || changed != test.changed {
			t.Fatalf("edit %q returned %q, %v, %v", test.url, editedID, changed, err)
		}
		target := resolve()
		if target.URL != test.url || target.IgnoreCertErrors != test.trusted ||
			target.TunnelConfigID != "c41b1bb7-aab3-4ad3-98d4-0ddc42ecab8b" {
			t.Fatalf("edit produced target %+v", target)
		}
	}
	var name, notes string
	var reference sql.NullString
	if err := database.QueryRow("SELECT Name, Notes, CredentialId FROM Nodes WHERE Id = ?", id).Scan(&name, &notes, &reference); err != nil ||
		name != "Renamed" || notes != "keep this" || reference.String != "retained" {
		t.Fatalf("bookmark edit changed legacy metadata: %q %q %v, %v", name, notes, reference, err)
	}
}

func TestSaveBrowserBookmarkAcceptsLongPathOnCreateAndEdit(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "bookmarks.db")
	if err := ensureElectronWorkspaceSchema(databasePath); err != nil {
		t.Fatal(err)
	}
	address := "https://demo.test:8443/" + strings.Repeat("x", 4095)
	id, _, err := saveBrowserBookmark(databasePath, browserBookmarkRequest{Name: "Demo", URL: address})
	if err != nil {
		t.Fatalf("create bookmark with a 4096-byte path: %v", err)
	}
	edited := strings.TrimSuffix(address, "x") + "y"
	if _, changed, err := saveBrowserBookmark(databasePath, browserBookmarkRequest{ID: id, Name: "Demo", URL: edited}); err != nil || changed {
		t.Fatalf("edit bookmark with a 4096-byte path: changed origin %v, error %v", changed, err)
	}
	request := workspaceNodeWriteRequest{ID: id, Name: "Renamed", Kind: "connection", Protocol: "https", Host: edited}
	if err := updateWorkspaceNode(databasePath, request); err != nil {
		t.Fatalf("rename the initial bookmark through the connection editor: %v", err)
	}
	for _, invalid := range []string{edited + "z", "https://" + strings.Repeat("x", 4097) + "/"} {
		request.Host = invalid
		if err := updateWorkspaceNode(databasePath, request); err == nil {
			t.Fatal("accepted an oversized path or host")
		}
	}
	target, err := resolveWebTarget(databasePath, webTargetRequest{NodeID: id})
	if err != nil || target.URL != edited {
		t.Fatalf("resolve edited bookmark: correct URL %v, error %v", target.URL == edited, err)
	}
}

func TestConnectionBrowserBookmarksStayWithOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "workspace.db")
	if err := ensureElectronWorkspaceSchema(path); err != nil {
		t.Fatal(err)
	}
	create := func(name string) string {
		t.Helper()
		id, err := createWorkspaceNode(path, workspaceNodeWriteRequest{
			Name: name, Kind: "connection", Protocol: "https", Host: "example.test/home",
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	first, second := create("First"), create("Second")
	save := func(request browserBookmarkRequest) string {
		t.Helper()
		id, changed, err := saveBrowserBookmark(path, request)
		if err != nil || changed {
			t.Fatalf("save returned %q, %t, %v", id, changed, err)
		}
		return id
	}
	id := save(browserBookmarkRequest{OwnerID: first, Name: "Local",
		URL: "https://example.test/page?discard=1#fragment"})
	for _, request := range []browserBookmarkRequest{
		{OwnerID: second, ID: id, Name: "Other browser"},
		{OwnerID: second, ID: id, Remove: true},
		{OwnerID: first, Name: "Own route", URL: "https://example.test/", TunnelConfigID: "invalid"},
		{OwnerID: first, ID: first, Remove: true},
	} {
		if _, _, err := saveBrowserBookmark(path, request); err == nil {
			t.Fatalf("accepted invalid bookmark operation %+v", request)
		}
	}
	save(browserBookmarkRequest{OwnerID: first, ID: id, Name: "Renamed"})
	if err := ensureElectronWorkspaceSchema(path); err != nil {
		t.Fatal(err)
	}
	read := func() []*treeNode {
		t.Helper()
		workspace, err := loadWorkspace(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(workspace.Tree) != 2 {
			t.Fatalf("bookmark writes created a workspace entry: %+v", workspace.Tree)
		}
		return workspace.Tree
	}
	tree := read()
	if tree[0].ID != first || tree[1].ID != second ||
		tree[0].BrowserBookmark.URL != "https://example.test:443/home" ||
		len(tree[0].BrowserBookmarks) != 1 || len(tree[1].BrowserBookmarks) != 0 ||
		tree[0].BrowserBookmarks[0] != (savedBrowserBookmark{ID: id, Name: "Renamed", URL: "https://example.test:443/page"}) {
		t.Fatalf("unexpected Browser connection data: %+v, %+v", tree[0], tree[1])
	}
	save(browserBookmarkRequest{OwnerID: first, ID: id, Remove: true})
	if tree := read(); len(tree[0].BrowserBookmarks) != 0 || tree[0].BrowserBookmark.URL != "https://example.test:443/home" {
		t.Fatalf("removal affected the connection: %+v", tree[0])
	}
}

func TestBrowserConnectionEnablingTrustScopesItToCurrentOrigin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "workspace.db")
	if err := ensureElectronWorkspaceSchema(path); err != nil {
		t.Fatal(err)
	}
	checked := true
	request := workspaceNodeWriteRequest{
		Name: "Browser", Kind: "connection", Protocol: "https", Host: "old.example.test",
		HTTPIgnoreCertErrors: &checked,
	}
	id, err := createWorkspaceNode(path, request)
	if err != nil {
		t.Fatal(err)
	}
	request.ID = id
	update := func() {
		t.Helper()
		if err := updateWorkspaceNode(path, request); err != nil {
			t.Fatal(err)
		}
	}
	resolvesTrust := func() bool {
		t.Helper()
		target, err := resolveWebTarget(path, webTargetRequest{NodeID: id})
		if err != nil {
			t.Fatal(err)
		}
		return target.IgnoreCertErrors
	}
	if !resolvesTrust() {
		t.Fatal("creating a Browser connection did not enable trust for its original origin")
	}
	request.Host = "old.example.test/console"
	update()
	if !resolvesTrust() {
		t.Fatal("editing only the path removed trust for the same origin")
	}
	request.Host = "current.example.test"
	update()
	if resolvesTrust() {
		t.Fatal("editing the address with the checkbox unchanged transferred trust from creation")
	}
	checked = false
	update()
	checked = true
	update()
	if !resolvesTrust() {
		t.Fatal("explicitly enabling trust did not scope it to the current origin")
	}
	request.Host = "another.example.test"
	update()
	if resolvesTrust() {
		t.Fatal("editing the address with the checkbox unchanged transferred the new trust")
	}
}
