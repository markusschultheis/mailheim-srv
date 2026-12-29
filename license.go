// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	_ "embed"
	"html"
)

// Programmsymbol: ein offener Briefumschlag, der zugleich ein Haus ist.
//
//go:embed static/icon.svg
var iconSVG []byte

//go:embed static/apple-touch-icon.png
var iconTouch []byte

// sourceURL ist die Adresse des Quellcodes dieser Fassung. Die Lizenz verlangt keine
// Herausgabe des Quellcodes; der Link ist ein freiwilliger Hinweis und wird beim Bauen
// gesetzt: go build -ldflags "-X main.sourceURL=https://…"
var sourceURL = ""

// licenseNote liefert den Hinweis für den Seitenfuß der Weboberfläche.
func licenseNote() string {
	const s = "Mailheim – Quelltext einsehbar, nur nicht-kommerzielle Nutzung (PolyForm Noncommercial 1.0.0)"
	if sourceURL == "" {
		return s
	}
	return s + ` · <a href="` + html.EscapeString(sourceURL) + `" rel="noreferrer">Quellcode</a>`
}
