package cpa

import _ "embed"

//go:embed icon.png
var embeddedIconPNG []byte

func iconBytes() []byte {
	return embeddedIconPNG
}
