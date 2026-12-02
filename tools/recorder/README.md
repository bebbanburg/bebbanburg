# recorder

Records exact fingerprints (JA4, JA3, HTTP/2, header order, and the header order of a
`fetch()` POST like the challenge page's) of **real browsers**
and of the **impersonation libraries** scrapers use, so bebbanburg can:

- seed the allowlist with genuine browser tuples (no crowd noise),
- flag impersonators whose TLS is right but HTTP/2 is not (or vice versa).

Run it on Linux (a throwaway VM is ideal). Everything talks to a local capture
server; the only downloads are browser builds and Python packages.

```sh
# 1. capture server (same fp code as the proxy)
go build -o fpcapture ./cmd/fpcapture
mkdir -p rec && ./fpcapture -dir rec &
echo "127.0.0.1 capture.test" | sudo tee -a /etc/hosts

# 2. real browsers: Chrome for Testing (113+), Chromium snapshots (45-112), every Firefox major
cd tools/recorder
export RECORDER_DIR=../../rec OLD_ROOT=/srv/bionic   # OLD_ROOT: see below
python3 record_browsers.py chrome 113 999
python3 record_browsers.py chromium 45 112
python3 record_browsers.py firefox 45 999

# 3. impersonators + plain clients
python3 -m venv /tmp/imp && /tmp/imp/bin/pip install curl_cffi rnet requests httpx
/tmp/imp/bin/python record_impersonators.py
(cd tlsclient && go mod tidy && go run .)

# 4. export and load
python3 export.py ../../rec/records.jsonl > ../../seeds/recordings.jsonl
# then rebuild bebbanburg: seeds/*.jsonl is embedded in the binary (feed url embed://recordings.jsonl)
bebbanburg feeds update -force recorded
```

Re-run steps 2-4 after browser releases (each run only records versions it
has not seen). Safari can only be recorded on macOS; `seeds/published.jsonl`
holds its fingerprints from public captures.

`wild.py` checks the seeds against real traffic: it pulls the busiest
ClientHellos of the last week from tlsfingerprint.io (counts from two
university and regional networks), converts them to JA4 and reports how much
of that traffic each kind of seed matches, and the busiest JA4s none does.

```sh
python3 wild.py pull /tmp/wild.jsonl          # busiest 5000 of the last week
python3 wild.py report /tmp/wild.jsonl ../../seeds/*.jsonl
```

Chromium before 59 and Firefox before 57 have no headless mode and run on a
private Xvfb display. Some of them, and Firefox 69 to 7x, crash on current
distributions (old content sandboxes reject glibc's `clone3`), so they run in an
Ubuntu 18.04 chroot. Firefox runs natively first and falls back to the chroot.

```sh
sudo debootstrap --variant=minbase bionic /srv/bionic http://archive.ubuntu.com/ubuntu
echo 'deb http://archive.ubuntu.com/ubuntu bionic main universe' | sudo tee /srv/bionic/etc/apt/sources.list
printf '127.0.0.1 localhost
127.0.0.1 capture.test
' | sudo tee /srv/bionic/etc/hosts
sudo cp /etc/machine-id /srv/bionic/etc/machine-id && sudo chmod 1777 /srv/bionic/tmp
for m in proc sys dev dev/pts dev/shm run tmp/.X11-unix workspace; do
  sudo mkdir -p /srv/bionic/$m && sudo mount --bind /$m /srv/bionic/$m; done
sudo chroot /srv/bionic sh -c 'apt-get update && apt-get install -y --no-install-recommends   libgtk2.0-0 libgtk-3-0 libnss3 libxss1 libasound2 libgconf-2-4 libxtst6 libdbus-glib-1-2   libxt6 libx11-xcb1 libcups2 libxrandr2 libpci3 fonts-dejavu-core'
```

Bind-mount whatever directory holds `RECORDER_DIR` (here `/workspace`). Native
snapshots from around Chromium 59 also need `libgconf-2.so.4` (Ubuntu's
`libgconf-2-4` package) unpacked into `$RECORDER_DIR/oldlibs`.
