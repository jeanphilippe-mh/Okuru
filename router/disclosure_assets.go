package router

import (
	"io/fs"
	"strings"
)

// disclosureAssets supports the escaped @ in security.txt's public-key URL.
// Echo intentionally matches static paths without unescaping. Only translate
// this one character in a flat public-key filename under .well-known.
type disclosureAssets struct{ fs.FS }

func (assets disclosureAssets) Open(name string) (fs.File, error) {
	const prefix = ".well-known/publickey."
	const suffix = ".asc"
	if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, suffix) {
		stem := strings.TrimSuffix(strings.TrimPrefix(name, prefix), suffix)
		local, domainAndID, escaped := strings.Cut(stem, "%40")
		if escaped && disclosureFilenamePart(local) && disclosureFilenamePart(domainAndID) {
			name = prefix + local + "@" + domainAndID + suffix
		}
	}
	return assets.FS.Open(name)
}

func disclosureFilenamePart(part string) bool {
	return part != "" && !strings.ContainsFunc(part, func(r rune) bool {
		return (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') &&
			(r < '0' || r > '9') && r != '.' && r != '_' && r != '-'
	})
}
