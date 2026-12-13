package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

type ProgressBar struct {
	mu       sync.Mutex
	out      io.Writer
	isTTY    bool
	prefix   string
	total    int
	current  int
	width    int
	start    time.Time
	lastDraw time.Time
}

func NewProgressBar(out io.Writer, prefix string, total int, width int) *ProgressBar {
	if width <= 0 {
		width = 28
	}
	isTTY := false
	if f, ok := out.(*os.File); ok {
		if info, err := f.Stat(); err == nil {
			isTTY = (info.Mode() & os.ModeCharDevice) != 0
		}
	}
	now := time.Now()
	pb := &ProgressBar{
		out:      out,
		isTTY:    isTTY,
		prefix:   prefix,
		total:    total,
		width:    width,
		start:    now,
		lastDraw: time.Time{},
	}
	pb.render(true)
	return pb
}

func (p *ProgressBar) Add(n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.current += n
	if p.total > 0 && p.current > p.total {
		p.current = p.total
	}
	p.render(false)
}

func (p *ProgressBar) Set(val int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.current = val
	if p.total > 0 && p.current > p.total {
		p.current = p.total
	}
	p.render(false)
}

func (p *ProgressBar) Finish() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.total > 0 {
		p.current = p.total
	}
	p.render(true)
	if p.isTTY {
		fmt.Fprintln(p.out)
	}
}

func (p *ProgressBar) render(force bool) {
	if !p.isTTY || p.total <= 0 {
		return
	}
	now := time.Now()
	if !force && p.current < p.total && now.Sub(p.lastDraw) < 80*time.Millisecond {
		return
	}
	p.lastDraw = now

	pct := float64(p.current) / float64(p.total)
	if pct < 0 {
		pct = 0
	} else if pct > 1 {
		pct = 1
	}

	filled := int(pct * float64(p.width))
	if filled > p.width {
		filled = p.width
	}

	var bar string
	switch {
	case filled >= p.width:
		bar = strings.Repeat("=", p.width)
	case filled == 0:
		bar = ">" + strings.Repeat("-", p.width-1)
	default:
		bar = strings.Repeat("=", filled-1) + ">" + strings.Repeat("-", p.width-filled)
	}

	elapsed := now.Sub(p.start).Round(100 * time.Millisecond)
	fmt.Fprintf(p.out, "\r%s [%s] %d/%d (%3.0f%%) %s", p.prefix, bar, p.current, p.total, pct*100, elapsed)
}
