package ratelimit

import (
	"strconv"
	"testing"
	"time"
)

func TestWindowsLimit(t *testing.T) {
	var w Windows
	t0 := time.Unix(1_700_000_000, 0).Truncate(time.Minute)
	for i := range 10 {
		if over, _ := w.Hit("k", 10, time.Minute, 0, t0.Add(time.Duration(i)*time.Second)); over {
			t.Fatalf("request %d over a limit of 10", i+1)
		}
	}
	over, retry := w.Hit("k", 10, time.Minute, 0, t0.Add(10*time.Second))
	if !over || retry != 50*time.Second {
		t.Fatalf("11th request: over %v retry %v", over, retry)
	}
	if over, _ := w.Hit("other", 10, time.Minute, 0, t0.Add(10*time.Second)); over {
		t.Fatal("keys share a count")
	}
	// 10 s into the next window, 5/6 of the previous 11 still weigh in.
	if over, _ := w.Hit("k", 10, time.Minute, 0, t0.Add(70*time.Second)); !over {
		t.Fatal("sliding estimate forgot the previous window")
	}
	if over, _ := w.Hit("k", 10, time.Minute, 0, t0.Add(150*time.Second)); over {
		t.Fatal("two windows later the count must be gone")
	}
}

func TestWindowsAdd(t *testing.T) {
	var w Windows
	t0 := time.Unix(1_700_000_000, 0).Truncate(time.Minute)
	for range 9 {
		w.Add("all", time.Minute, t0)
	}
	if n := w.Add("all", time.Minute, t0.Add(30*time.Second)); n != 10 {
		t.Fatalf("count %v", n)
	}
	if n := w.Add("all", time.Minute, t0.Add(90*time.Second)); n != 6 {
		t.Fatalf("sliding count %v", n)
	}
}

func TestWindowsTimeout(t *testing.T) {
	var w Windows
	t0 := time.Unix(1_700_000_000, 0)
	w.Hit("k", 1, time.Second, time.Minute, t0)
	over, retry := w.Hit("k", 1, time.Second, time.Minute, t0)
	if !over || retry != time.Minute {
		t.Fatalf("over %v retry %v", over, retry)
	}
	if over, retry := w.Hit("k", 1, time.Second, time.Minute, t0.Add(30*time.Second)); !over || retry != 30*time.Second {
		t.Fatalf("timeout not kept: over %v retry %v", over, retry)
	}
	if over, _ := w.Hit("k", 1, time.Second, time.Minute, t0.Add(61*time.Second)); over {
		t.Fatal("timeout never ended")
	}
	w.Sweep(t0.Add(70 * time.Second))
	if w.Len() != 0 {
		t.Fatal("sweep kept an idle key")
	}
}

func TestWindowsBounded(t *testing.T) {
	var w Windows
	now := time.Now()
	for i := range maxKeys + 10 {
		w.Hit(strconv.Itoa(i), 5, time.Minute, 0, now)
	}
	if w.Len() != maxKeys {
		t.Fatalf("%d keys", w.Len())
	}
}

func TestDecay(t *testing.T) {
	var d Decay
	t0 := time.Unix(1_700_000_000, 0)
	h := 10 * time.Minute
	d.Add("k", 4, h, t0)
	if v := d.Get("k", h, t0.Add(h)); v != 2 {
		t.Fatalf("after one half-life %v", v)
	}
	if v := d.Add("k", 1, h, t0.Add(2*h)); v != 2 {
		t.Fatalf("after two half-lives plus one %v", v)
	}
	if v := d.Get("k", h, t0.Add(2*h+h/2)); v != 1.5 {
		t.Fatalf("between halvings %v", v)
	}
	if v := d.Get("k", h, t0.Add(1000*h)); v != 0 {
		t.Fatalf("long gone %v", v)
	}
	d.Sweep(h, t0.Add(100*h))
	if v := d.Get("k", h, t0); v != 0 {
		t.Fatal("sweep kept a faded key")
	}
	d.Add("k", 3, h, t0)
	d.Reset("k")
	if d.Get("k", h, t0) != 0 {
		t.Fatal("reset")
	}
}
