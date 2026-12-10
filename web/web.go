// Package web embeds the Armada dashboard and alert runbooks. The device
// install scripts are in web/installer.
package web

import "embed"

// FS holds the dashboard's static files under "static/".
//
//go:embed static
var FS embed.FS

// Runbooks are what to do about each kind of alert, by support tier
// (runbooks/<condition>.md). The dashboard shows them, and alert
// notifications link to them.
//
//go:embed runbooks/*.md
var Runbooks embed.FS
