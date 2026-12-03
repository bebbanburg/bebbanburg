-- Checks from reviewing two native solvers' playbooks: github.com/9xz/reverseakamai
-- (with github.com/9xz/native-payload) and CircuitSavage/cloudflare-turnstile-reversed.
-- All in shadow until a soak shows no real browser trips them.
INSERT INTO weights (code, weight, note, soft, shadow) VALUES
 ('tls-pq-era', 60, 'the post-quantum key share dates the TLS stack to another release than the UA claims (Kyber under Chrome 133+, ML-KEM under 127 or older)', 0, 1),
 ('js-gl-hash-contested', 60, 'the WebGL drawing was learned under three or more GPU vendors and this claim is not its usual one: a capture replayed with a GPU string picked per session', 0, 1),
 ('js-pow-rate', 60, 'the proof of work was solved faster than any browser can derive it', 0, 1)
 ON CONFLICT DO NOTHING;
