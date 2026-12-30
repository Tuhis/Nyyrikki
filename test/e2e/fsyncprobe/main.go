//go:build e2e

// Temporary measurement: 4 KiB append + fsync, five times a second, in each
// directory given; prints the latency distribution every minute and in total.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

func report(dir, what string, d []time.Duration) {
	if len(d) == 0 {
		return
	}
	s := append([]time.Duration(nil), d...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	q := func(p float64) time.Duration { return s[int(p*float64(len(s)-1))].Round(time.Microsecond) }
	over := 0
	for _, v := range s {
		if v > time.Second {
			over++
		}
	}
	fmt.Printf("FSYNC %s %s %s n=%d p50=%v p90=%v p99=%v max=%v over1s=%d\n",
		time.Now().UTC().Format("15:04:05"), dir, what, len(s), q(.5), q(.9), q(.99), q(1), over)
}

func main() {
	var wg sync.WaitGroup
	for _, dir := range os.Args[1:] {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f, err := os.Create(filepath.Join(dir, "fsyncprobe"))
			if err != nil {
				panic(err)
			}
			buf := make([]byte, 4096)
			var all, min []time.Duration
			next := time.Now().Add(time.Minute)
			for {
				t := time.Now()
				if _, err := f.Write(buf); err != nil {
					panic(err)
				}
				if err := f.Sync(); err != nil {
					panic(err)
				}
				d := time.Since(t)
				all, min = append(all, d), append(min, d)
				if time.Now().After(next) {
					report(dir, "minute", min)
					report(dir, "total", all)
					min, next = nil, time.Now().Add(time.Minute)
				}
				time.Sleep(200 * time.Millisecond)
			}
		}()
	}
	wg.Wait()
}
