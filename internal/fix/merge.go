package fix

import (
	"encoding/json"
	"fmt"
)

// keepRecorded is the Merge of a fix whose first revert data holds the whole
// original state, so a later Apply has nothing to add.
func keepRecorded(recorded, _ []byte) ([]byte, error) {
	return recorded, nil
}

// mergeState decodes both revert payloads, combines them with merge and
// encodes the result. Pure — no I/O.
func mergeState[T any](recorded, latest []byte, merge func(recorded, latest T) T) ([]byte, error) {
	var first, next T
	if err := json.Unmarshal(recorded, &first); err != nil {
		return nil, fmt.Errorf("decoding recorded rollback data: %w", err)
	}
	if err := json.Unmarshal(latest, &next); err != nil {
		return nil, fmt.Errorf("decoding rollback data: %w", err)
	}
	data, err := json.Marshal(merge(first, next))
	if err != nil {
		return nil, fmt.Errorf("encoding rollback data: %w", err)
	}
	return data, nil
}
