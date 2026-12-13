# Dry run: "Write a devcrypto plugin backed by a virtio device on QNX 8.0"

A run of the codelab (`docs/codelab/qnx-devcrypto-virtio/qnx-devcrypto-virtio.md`) from a fresh start on 2026-12-13, recorded command by command. Output is copied from the run; slog timestamps are left out.

## Setup

| Item | Value |
|---|---|
| Host | Arch Linux x86_64, QNX SDP 8.0 in `~/qnx800`, QEMU 11.1.3 |
| Target | QNX 8.0.0 x86_64 QEMU image from `mkqnximage`, user `qnxuser` with sudo, reached as `qnxuser@192.168.122.146` |
| Code | Fresh `git clone` of commit `e8eae86` into an empty directory |

**Differences from a reader's run (stated plainly):**

- The clone came from the local repository at that commit, not from GitHub, because the repository was not public yet. The tree is the same.
- The VM was already running with the virtio-crypto device configured, so the first step was not redone and the VM was not restarted. That step itself (adding the device with `mkqnximage --clean --run`) was verified separately on a new `mkqnximage` directory.
- The target was clean at the start: no `devcrypto` running, the codelab's files removed from `/tmp`.
- The reader's files (`mini-plugin.c`, `cbc-client.c`, `Makefile`) were written by `tools/extract-codelab.py`, which copies the codelab's code blocks in order. That is the "typing" a reader does, and it proves the blocks are complete.
- Rendering was checked separately on 2026-12-13 in a clone of qnx/codelabs, with claat built from qnx/tools: `claat export` ok (13 steps), `node generate-codelabs.js` 21 codelabs / 0 skipped / 0 warnings, `node --test 'test/*.test.js'` 41/41.

## Transcript

### Target state before the run

```
$ ssh qnxuser@192.168.122.146 'echo devcrypto running: $(sudo pidin -F "%a %N" | grep -c devcrypto); ls /dev/crypto'
devcrypto running: 0
ls: /dev/crypto: No such file or directory
```

### Step "Get the driver library and check the device"

```
$ git clone <repository> vhsm-qnx && cd vhsm-qnx && git log --oneline -1
e8eae86 README fault-injection row from today's runs; codelab stops devcrypto by pid
$ bash -c 'source ~/qnx800/qnxsdp-env.sh && make all'
(exit 0, 0 warnings)
$ make run-vcrypto-test VM=qnxuser@192.168.122.146 | tail -1
== 15/15 passed, 0 failed ==
```

### Steps "Write the plugin" (4 parts), "Write a client", "Build"

```
$ mkdir -p examples/my-plugin
$ python3 tools/extract-codelab.py docs/codelab/qnx-devcrypto-virtio/qnx-devcrypto-virtio.md examples/my-plugin
mini-plugin.c: 4 block(s)
cbc-client.c: 1 block(s)
Makefile: 1 block(s)
$ cd examples/my-plugin && bash -c 'source ~/qnx800/qnxsdp-env.sh && make'
(0 warnings, 0 errors)
$ ls mini-plugin.so cbc-client
cbc-client
mini-plugin.so
```

### Step "Load the plugin and run the client"

```
$ ssh qnxuser@192.168.122.146 'sh /tmp/vhsm-ctl.sh stop 2>/dev/null; true'
$ scp mini-plugin.so cbc-client ../../tools/vhsm-ctl.sh qnxuser@192.168.122.146:/tmp/
$ ssh qnxuser@192.168.122.146 'sh /tmp/vhsm-ctl.sh start /tmp/mini-plugin.so'
$ ssh qnxuser@192.168.122.146 /tmp/cbc-client
[PASS] NIST SP 800-38A F.2.1 AES-128-CBC encrypt
[PASS] NIST SP 800-38A F.2.2 AES-128-CBC decrypt
$ ssh qnxuser@192.168.122.146 'sudo slog2info | grep mini:'
devcrypto: mini: registered mini-virtio-aes-cbc
devcrypto: mini: device opened (MSI-X)
```

The first `stop` does nothing on a clean target (nothing was recorded yet). The helper started `devcrypto` with its stdio detached and recorded its pid:

```
$ ssh qnxuser@192.168.122.146 'sh /tmp/vhsm-ctl.sh status'
devcrypto 39211042: devcrypto
```

### Extra checks (troubleshooting table, step 5)

Troubleshooting row "scp Failure when copying the plugin" (devcrypto still running):

```
$ scp mini-plugin.so qnxuser@192.168.122.146:/tmp/
scp: dest open "/tmp/mini-plugin.so": Failure
scp: failed to upload file mini-plugin.so to /tmp/
```

Step 5, stopping the reader's own `devcrypto` by its recorded pid, then the troubleshooting row "open /dev/crypto: No such file or directory":

```
$ ssh qnxuser@192.168.122.146 'sh /tmp/vhsm-ctl.sh stop'
vhsm-ctl: stopped devcrypto (pid 39211042)
$ ssh qnxuser@192.168.122.146 'ls /dev/crypto; /tmp/cbc-client'
ls: /dev/crypto: No such file or directory
open /dev/crypto (is devcrypto running?): No such file or directory
$ scp mini-plugin.so qnxuser@192.168.122.146:/tmp/ && echo copy ok after stop
copy ok after stop
```

## Result

Every step worked as written. Both NIST SP 800-38A vectors pass through `/dev/crypto`, the reader's `devcrypto` is started and stopped by its recorded pid, and two rows of the troubleshooting table were reproduced exactly. No changes to the codelab were needed after this run.

## To do before submitting to qnx/codelabs

- Make the vhsm-qnx repository public, so the clone URL in the codelab works.
