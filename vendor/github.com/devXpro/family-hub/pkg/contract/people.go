package contract

import "hash/fnv"

// PaletteColor is one colour of PeoplePalette: the hex the apps draw in the light and in the dark appearance.
type PaletteColor struct {
	Name  string `json:"name"`
	Light string `json:"light"`
	Dark  string `json:"dark"`
}

// PeoplePalette are the colours of the people on a row (TabPerson), in order. A person's colour is chosen by their id
// (PersonColor), so it is the same on every screen, on the web and in the iPhone app. The web app and the iPhone app
// each hard-code this list, and their tests check it against docs/snippets/people-palette.json, written from it.
var PeoplePalette = []PaletteColor{
	{Name: "blue", Light: "#007AFF", Dark: "#0A84FF"},
	{Name: "purple", Light: "#AF52DE", Dark: "#BF5AF2"},
	{Name: "orange", Light: "#FF9500", Dark: "#FF9F0A"},
	{Name: "pink", Light: "#FF2D55", Dark: "#FF375F"},
	{Name: "teal", Light: "#30B0C7", Dark: "#40C8E0"},
	{Name: "green", Light: "#34C759", Dark: "#30D158"},
	{Name: "indigo", Light: "#5856D6", Dark: "#5E5CE6"},
	{Name: "brown", Light: "#A2845E", Dark: "#AC8E68"},
}

// PersonColorIndex is the index in PeoplePalette of the person with id: the FNV-1a 32-bit hash of the UTF-8 bytes of
// id (offset 0x811c9dc5, prime 0x01000193), modulo len(PeoplePalette).
func PersonColorIndex(id string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	return int(h.Sum32() % uint32(len(PeoplePalette))) //nolint:gosec // the palette has 8 entries
}

// PersonColor is the colour of the person with id: PeoplePalette[PersonColorIndex(id)].
func PersonColor(id string) PaletteColor { return PeoplePalette[PersonColorIndex(id)] }
