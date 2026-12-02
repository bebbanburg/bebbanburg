package challenge

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A DOM with just enough box and flex layout for the probe. Real browsers are
// checked by TestProbeRealBrowser.
const layoutDOM = `function El(){this.style={cssText:""};this.children=[];this.parentNode=null}
El.prototype.appendChild=function(c){c.parentNode=this;this.children.push(c);return c};
El.prototype.removeChild=function(c){this.children.splice(this.children.indexOf(c),1);c.parentNode=null;return c};
El.prototype.attachShadow=function(){return this};
El.prototype.css=function(k){var m=this.style.cssText.split(";").filter(function(d){return d.split(":")[0].trim()===k}).pop();return m?m.split(":")[1].trim():""};
El.prototype.px=function(k){return parseInt(this.css(k))||0};
El.prototype.pad=function(i){var p=this.css("padding").split(" ").map(function(s){return parseInt(s)||0});while(p.length<4)p.push(p[p.length%2]||p[0]);return p[i]};
Object.defineProperty(El.prototype,"offsetWidth",{get:function(){return this.px("width")+this.pad(1)+this.pad(3)}});
Object.defineProperty(El.prototype,"offsetHeight",{get:function(){return this.px("height")+this.pad(0)+this.pad(2)}});
Object.defineProperty(El.prototype,"offsetLeft",{get:function(){var x=0,s=this.parentNode.children;for(var i=0;s[i]!==this;i++)x+=s[i].px("margin-left")+s[i].offsetWidth;return x+this.px("margin-left")}});
var document={createElement:function(){return new El()},body:new El()};`

const flatDOM = `function El(){this.style={};this.parentNode=null}
El.prototype.appendChild=function(c){c.parentNode=this;return c};
El.prototype.removeChild=function(c){return c};
El.prototype.offsetWidth=0;El.prototype.offsetHeight=0;El.prototype.offsetLeft=0;
var document={createElement:function(){return new El()},body:new El()};`

func runProbes(t *testing.T, dom string, n int, answer func(*Issuer, string) string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	is, _ := NewIssuer(make([]byte, 32), Config{TokenTTL: time.Minute, Difficulty: 1})
	var js strings.Builder
	js.WriteString(dom + "\nvar out=[];\n")
	var want []string
	for range n {
		tok, _ := is.Issue("b", "/")
		js.WriteString("(function(){" + string(is.ProbeJS(tok)) + "out.push(String(__abp()));})();\n")
		want = append(want, answer(is, tok))
	}
	js.WriteString(`console.log(out.join(","));`)
	f := filepath.Join(t.TempDir(), "probe.js")
	if err := os.WriteFile(f, []byte(js.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	b, err := exec.Command(node, f).Output()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSpace(string(b)), ",")
	if len(got) != len(want) {
		t.Fatalf("got %d results", len(got))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("probe %d: js %s, go %s", i, got[i], want[i])
		}
	}
}

func TestProbeJSMatchesGo(t *testing.T) {
	runProbes(t, layoutDOM, 300, (*Issuer).ProbeAnswer)
}

func TestProbeWithoutLayoutIsRecognised(t *testing.T) {
	runProbes(t, flatDOM, 100, func(is *Issuer, tok string) string {
		n, _ := is.tokenNonce(tok)
		if is.probeAnswer(n, false) == is.probeAnswer(n, true) {
			t.Fatal("layout must change the answer")
		}
		return strconv.FormatUint(uint64(is.probeAnswer(n, false)), 10)
	})
}

// Set BEBBANBURG_CHROME to a Chrome, Chromium or Edge binary when none is on PATH.
func TestProbeRealBrowser(t *testing.T) {
	bin := os.Getenv("BEBBANBURG_CHROME")
	for _, name := range []string{"google-chrome", "chromium", "chromium-browser"} {
		if bin != "" {
			break
		}
		bin, _ = exec.LookPath(name)
	}
	if bin == "" {
		t.Skip("no Chrome; set BEBBANBURG_CHROME")
	}
	is, _ := NewIssuer(make([]byte, 32), Config{TokenTTL: time.Minute, Difficulty: 1})
	var page strings.Builder
	page.WriteString("<!DOCTYPE html><html><body><script>var out=[];</script>\n")
	var want []string
	for range 200 {
		tok, _ := is.Issue("b", "/")
		page.WriteString("<script>" + string(is.ProbeJS(tok)) + "out.push(String(__abp()));</script>\n")
		want = append(want, is.ProbeAnswer(tok))
	}
	page.WriteString(`<script>var p=document.createElement("pre");p.id="out";p.textContent=out.join(",");document.body.appendChild(p);</script></body></html>`)
	dir := t.TempDir()
	f := filepath.Join(dir, "probe.html")
	if err := os.WriteFile(f, []byte(page.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, scale := range []string{"1", "1.25", "1.5"} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		b, err := exec.CommandContext(ctx, bin, "--headless", "--no-sandbox", "--disable-gpu",
			"--user-data-dir="+filepath.Join(dir, "profile"+scale), "--force-device-scale-factor="+scale,
			"--dump-dom", "file://"+filepath.ToSlash(f)).Output()
		cancel()
		if err != nil {
			t.Fatalf("scale %s: %v", scale, err)
		}
		m := regexp.MustCompile(`<pre id="out">([0-9,]*)</pre>`).FindSubmatch(b)
		if m == nil {
			t.Fatalf("scale %s: no output", scale)
		}
		got := strings.Split(string(m[1]), ",")
		if len(got) != len(want) {
			t.Fatalf("scale %s: got %d results", scale, len(got))
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("scale %s, probe %d: browser %s, go %s", scale, i, got[i], want[i])
			}
		}
	}
}

func TestProbeDiffersPerToken(t *testing.T) {
	is, _ := NewIssuer(make([]byte, 32), Config{TokenTTL: time.Minute})
	a, _ := is.Issue("b", "/")
	b, _ := is.Issue("b", "/")
	if is.ProbeJS(a) == is.ProbeJS(b) || is.ProbeAnswer(a) == is.ProbeAnswer(b) {
		t.Fatal("probe must differ per token")
	}
	if is.ProbeAnswer("forged.token") != "" {
		t.Fatal("forged token must not yield an answer")
	}
}

// page.js parses; nothing else compiles it.
func TestPageJSParses(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	if out, err := exec.Command(node, "--check", "page.js").CombinedOutput(); err != nil {
		t.Fatalf("page.js: %v\n%s", err, out)
	}
}
