package challenge

import (
	"os"
	"testing"
)

// Throughput of WebCrypto PBKDF2 in real browsers, to choose pow_cost.
// BEBBANBURG_BENCH=1 to run.
func TestPBKDF2BrowserSpeed(t *testing.T) {
	if os.Getenv("BEBBANBURG_BENCH") == "" {
		t.Skip("set BEBBANBURG_BENCH=1")
	}
	page := `<!DOCTYPE html><html><body><script>
var out=[];
function one(c,it){var b=new Uint8Array(4);new DataView(b.buffer).setUint32(0,c);
 return crypto.subtle.importKey("raw",b,"PBKDF2",false,["deriveBits"]).then(function(k){
 return crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt:new Uint8Array(16),iterations:it},k,256);});}
async function run(it,par,n){var t=performance.now();for(var c=0;c<n;c+=par){var ps=[];for(var j=0;j<par;j++)ps.push(one(c+j,it));await Promise.all(ps);}
 return (performance.now()-t)/n;}
(async function(){for(const it of [1000,2000,5000])for(const par of [1,4,8]){out.push(it+"/"+par+"="+(await run(it,par,200)).toFixed(3)+"ms");}
 fetch("/out",{method:"POST",body:out.join(",")});})();
</script></body></html>`
	for name, run := range browsers {
		t.Run(name, func(t *testing.T) { t.Log(name, run(t, page)) })
	}
}
