package core

import (
	"fmt"
	"math"
	"strings"
)

type PieSlice struct {
	Label string
	Value int
	Color string
}

type PieChart struct {
	Title  string
	Slices []PieSlice
}

var pieColors = []string{
	"\033[31m",       // red
	"\033[32m",       // green
	"\033[33m",       // yellow
	"\033[34m",       // blue
	"\033[35m",       // magenta
	"\033[36m",       // cyan
	"\033[38;5;208m", // orange
	"\033[38;5;199m", // pink
	"\033[38;5;118m", // lime
	"\033[38;5;51m",  // aqua
}

var pieShades = []string{"▓", "▒", "░", "█", "▊", "▌", "▐"}

func DrawPieChart(title string, slices []PieSlice) {
	total := 0
	for _, s := range slices {
		total += s.Value
	}
	if total == 0 {
		fmt.Printf("  \033[1m%s\033[0m: \033[90m(no data)\033[0m\n", title)
		return
	}

	fmt.Printf("\n  \033[1m%s\033[0m\n", title)
	fmt.Printf("  %s\n", strings.Repeat("─", 50))

	height := 10
	for row := 0; row < height; row++ {
		fmt.Print("  ")
		for _, slice := range slices {
			angle := float64(slice.Value) / float64(total) * 360.0
			char := sliceChar(row, height, angle)
			fmt.Print(slice.Color + char + Reset)
		}
		fmt.Println()
	}

	fmt.Println()
	for i, slice := range slices {
		pct := float64(slice.Value) / float64(total) * 100.0
		color := slice.Color
		if color == "" {
			color = pieColors[i%len(pieColors)]
		}
		barLen := int(pct / 5)
		if barLen < 1 && pct > 0 {
			barLen = 1
		}
		bar := strings.Repeat("█", barLen)
		fmt.Printf("  %s%s\033[0m %s \033[1m%d\033[0m (\033[90m%.1f%%\033[0m)\n",
			color, bar, slice.Label, slice.Value, pct)
	}
	fmt.Printf("  %s\n\n", strings.Repeat("─", 50))
}

func sliceChar(row, height int, angle float64) string {
	if row >= height {
		return " "
	}
	fillRatio := float64(height-row) / float64(height)
	threshold := angle / 360.0
	if fillRatio <= threshold {
		shadeIdx := int(fillRatio * float64(len(pieShades)))
		if shadeIdx >= len(pieShades) {
			shadeIdx = len(pieShades) - 1
		}
		if shadeIdx < 0 {
			shadeIdx = 0
		}
		return pieShades[shadeIdx]
	}
	return " "
}

func DrawDonutChart(title string, slices []PieSlice) {
	total := 0
	for _, s := range slices {
		total += s.Value
	}
	if total == 0 {
		return
	}

	fmt.Printf("\n  \033[1m%s\033[0m\n", title)
	fmt.Printf("  %s\n", strings.Repeat("─", 50))

	radius := 6
	for y := -radius; y <= radius; y++ {
		fmt.Print("  ")
		for x := -radius * 2; x <= radius*2; x++ {
			dist := math.Sqrt(float64(x*x*4 + y*y*radius))
			innerDist := math.Sqrt(float64(x*x*4 + y*y*(radius-2)))
			if dist < float64(radius)+0.5 && innerDist > float64(radius-2)-0.5 {
				angle := math.Atan2(float64(y), float64(x)/2) * 180.0 / math.Pi
				if angle < 0 {
					angle += 360
				}
				cumAngle := 0.0
				for i, slice := range slices {
					sliceAngle := float64(slice.Value) / float64(total) * 360.0
					if angle >= cumAngle && angle < cumAngle+sliceAngle {
						color := slice.Color
						if color == "" {
							color = pieColors[i%len(pieColors)]
						}
						fmt.Print(color + "█" + Reset)
						break
					}
					cumAngle += sliceAngle
				}
			} else if dist < float64(radius)+0.5 {
				fmt.Print("  ")
			} else {
				fmt.Print("  ")
			}
		}
		fmt.Println()
	}
	fmt.Println()

	for i, slice := range slices {
		pct := float64(slice.Value) / float64(total) * 100.0
		color := slice.Color
		if color == "" {
			color = pieColors[i%len(pieColors)]
		}
		barLen := int(pct / 5)
		if barLen < 1 && pct > 0 {
			barLen = 1
		}
		bar := strings.Repeat("█", barLen)
		fmt.Printf("  %s%s\033[0m %s \033[1m%d\033[0m (\033[90m%.1f%%\033[0m)\n",
			color, bar, slice.Label, slice.Value, pct)
	}
	fmt.Printf("  %s\n\n", strings.Repeat("─", 50))
}

func DrawVulnBreakdown(vulnTypes map[string]int) {
	var slices []PieSlice
	typeColors := map[string]string{
		"critical": "\033[31m",
		"high":     "\033[38;5;208m",
		"medium":   "\033[33m",
		"low":      "\033[32m",
		"info":     "\033[36m",
	}
	for t, c := range vulnTypes {
		color := typeColors[strings.ToLower(t)]
		if color == "" {
			color = "\033[34m"
		}
		slices = append(slices, PieSlice{Label: t, Value: c, Color: color})
	}
	DrawPieChart("Vulnerability Distribution", slices)
}

func DrawHorizontalBar(title string, items []struct {
	Label string
	Value int
	Max   int
	Color string
}) {
	if len(items) == 0 {
		return
	}
	maxVal := items[0].Max
	for _, it := range items {
		if it.Max > maxVal {
			maxVal = it.Max
		}
	}
	if maxVal == 0 {
		maxVal = 1
	}

	width := 40
	fmt.Printf("\n  \033[1m%s\033[0m\n", title)
	fmt.Printf("  %s\n", strings.Repeat("─", 50))
	for _, it := range items {
		pct := float64(it.Value) / float64(maxVal)
		barLen := int(pct * float64(width))
		if barLen < 1 && it.Value > 0 {
			barLen = 1
		}
		color := it.Color
		if color == "" {
			color = "\033[36m"
		}
		bar := color + strings.Repeat("█", barLen) + Reset
		fmt.Printf("  %s %s %s%d\033[0m\n", bar, it.Label, color, it.Value)
	}
	fmt.Printf("  %s\n\n", strings.Repeat("─", 50))
}

func DrawSparkline(data []int, color string) {
	if len(data) == 0 {
		return
	}
	max := data[0]
	for _, v := range data {
		if v > max {
			max = v
		}
	}
	if max == 0 {
		max = 1
	}

	sparkChars := []string{"▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"}
	if color == "" {
		color = "\033[36m"
	}

	fmt.Print("  " + color)
	for _, v := range data {
		idx := v * (len(sparkChars) - 1) / max
		if idx >= len(sparkChars) {
			idx = len(sparkChars) - 1
		}
		fmt.Print(sparkChars[idx])
	}
	fmt.Println(Reset)
}
