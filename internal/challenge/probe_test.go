package challenge

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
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
El.prototype.getBoundingClientRect=function(){var m=/scale\((\d+)\) rotate\(90deg\)/.exec(this.css("transform")),s=m?+m[1]:1,w=this.offsetWidth,h=this.offsetHeight;return m?{width:s*h+1e-14,height:s*w-1e-14}:{width:w,height:h}};
var document={createElement:function(){return new El()},body:new El()};`

const flatDOM = `function El(){this.style={};this.parentNode=null}
El.prototype.appendChild=function(c){c.parentNode=this;return c};
El.prototype.removeChild=function(c){return c};
El.prototype.offsetWidth=0;El.prototype.offsetHeight=0;El.prototype.offsetLeft=0;
El.prototype.getBoundingClientRect=function(){return {width:0,height:0}};
var document={createElement:function(){return new El()},body:new El()};`

// probeSignals varies per probe and holds non-ASCII, including a surrogate
// pair, so the bind hash must agree on UTF-16 code units.
func probeSignals(i int) Signals {
	return Signals{UA: "Mozilla/5.0 é😀 " + strconv.Itoa(i), Langs: []string{"fr-FR", "fr"}, HWC: i % 17, Screen: [2]int{1920, 1080 + i}, TZ: "Europe/Paris"}
}

func bindArg(s Signals) string {
	b, _ := json.Marshal(s.BindString())
	return string(b)
}

func runProbes(t *testing.T, dom string, n int, answer func(*Issuer, string, Signals) string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	is, _ := NewIssuer(make([]byte, 32), Config{TokenTTL: time.Minute, Difficulty: 1})
	var js strings.Builder
	js.WriteString(dom + "\nvar out=[];\n")
	var want []string
	for i := range n {
		tok, _ := is.Issue("b", "/")
		js.WriteString("(function(){" + string(is.ProbeJS(tok)) + "out.push(String(__abp(" + bindArg(probeSignals(i)) + ")));})();\n")
		want = append(want, answer(is, tok, probeSignals(i)))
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
	runProbes(t, flatDOM, 100, func(is *Issuer, tok string, s Signals) string {
		n, _ := is.tokenNonce(tok)
		if is.probeAnswer(n, false, s.BindString()) == is.probeAnswer(n, true, s.BindString()) {
			t.Fatal("layout must change the answer")
		}
		return strconv.FormatUint(uint64(is.probeAnswer(n, false, s.BindString())), 10)
	})
}

// The page calls __abp at send time, long after load, so the probes run
// after load and a frame here too: at startup headless Chrome may apply a
// forced scale factor after the first script has run.
func TestProbeRealBrowser(t *testing.T) {
	is, _ := NewIssuer(make([]byte, 32), Config{TokenTTL: time.Minute, Difficulty: 1})
	var page strings.Builder
	page.WriteString("<!DOCTYPE html><html><body><script>var out=[],jobs=[];</script>\n")
	var want []string
	for i := range 200 {
		tok, _ := is.Issue("b", "/")
		page.WriteString("<script>" + string(is.ProbeJS(tok)) + "(function(f){jobs.push(function(){out.push(String(f(" + bindArg(probeSignals(i)) + ")))})})(__abp);</script>\n")
		want = append(want, is.ProbeAnswer(tok, probeSignals(i)))
	}
	page.WriteString(`<script>addEventListener("load",function(){requestAnimationFrame(function(){jobs.forEach(function(j){j()});fetch("/out",{method:"POST",body:out.join(",")})})});</script></body></html>`)
	for _, scale := range []string{"1", "1.25", "1.5"} {
		got := strings.Split(pageInChrome(t, page.String(), "--force-device-scale-factor="+scale), ",")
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
	if is.ProbeJS(a) == is.ProbeJS(b) || is.ProbeAnswer(a, Signals{}) == is.ProbeAnswer(b, Signals{}) {
		t.Fatal("probe must differ per token")
	}
	if is.ProbeAnswer("forged.token", Signals{}) != "" {
		t.Fatal("forged token must not yield an answer")
	}
	if is.ProbeAnswer(a, Signals{UA: "x"}) == is.ProbeAnswer(a, Signals{UA: "y"}) {
		t.Fatal("the answer must depend on the signals")
	}
}
