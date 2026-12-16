package main

import (
	"encoding/json"
	"errors"
)

const lastVisualChangelogVersionKey = "LastVisualChangelogVersion"

func parseVisualChangelogVersion(raw string) (appVersion, bool) {
	version, valid := parseAppVersion(raw)
	return version, valid && version.length == 3 && version.String() == raw
}

type launchVersionResult struct {
	Claimed  bool `json:"claimed"`
	Upgraded bool `json:"upgraded,omitempty"`
}

// Record stable launches without slides too, so even an unseen older release cannot
// appear after a downgrade. Claims and the version record share one transaction.
func claimVisualChangelog(databasePath, appVersion string, hasChangelog bool) (launchVersionResult, error) {
	version, valid := parseVisualChangelogVersion(appVersion)
	if !valid {
		return launchVersionResult{}, nil
	}

	_, settingsPath := authPaths(databasePath)
	var result launchVersionResult
	err := updateSettingsDocumentWithOptions(settingsPath, settingsDocumentUpdateOptions{}, func(document map[string]json.RawMessage) (bool, error) {
		if stored, exists := document[lastVisualChangelogVersionKey]; exists {
			var lastVersion string
			if err := json.Unmarshal(stored, &lastVersion); err != nil {
				return false, err
			}
			last, valid := parseVisualChangelogVersion(lastVersion)
			if !valid {
				return false, errors.New("invalid recorded visual changelog version")
			}
			if !last.lessThan(version) {
				return false, nil
			}
			result.Upgraded = true
		}
		document[lastVisualChangelogVersionKey], _ = json.Marshal(appVersion)
		result.Claimed = hasChangelog && version.components[2] == 0
		return true, nil
	})
	if err != nil {
		return launchVersionResult{}, err
	}
	return result, nil
}
