package main

import (
	"fmt"
	"strings"
)

const bannerRaw = `
\033[36m
  ██████  █████  ██   ██ ██████  ██████
 ██  ████ ██  ██ ██   ██ ██  ██ ██  ██
 ██  ██ █ ███████ ███████ ██████ ██  ██
 ██  ██ █ ██  ██ ██  ██ ██ ██    ██  ██
 ██████   ██  ██ ██  ██ ██ ██    ██████
\033[0m
\033[33m╔══════════════════════════════════════════════════════════════╗
║    QAHR v%s - قاهر Pentesting Framework               ║
║           Ahmed Ayman Fikry | +20 10 36795229            ║
║              Al-Wahsh-Lab | Palestine                    ║
╚══════════════════════════════════════════════════════════════╝
\033[0m
`

func PrintBanner(version string) {
	banner := strings.ReplaceAll(bannerRaw, "\\033", "\033")
	fmt.Printf(banner, version)
}
