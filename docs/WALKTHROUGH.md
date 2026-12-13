# vHSM for QNX: code walkthrough

One CAN frame's path through the system, from the bottom layer up:

```
ecu-tx ──secoc_protect──► /dev/crypto ──► devcrypto ──► devcrypto-virtio.so ──► libvcrypto ──► virtio-crypto (QEMU)
   │                       (cryptodev ioctl)  (QNX)        (our plugin)         (our driver)    (the "HSM")
   └──vbus_send──► vbus (QNX message passing) ──► ecu-rx (secoc_verify) + attacker (sniffs, replays, forges)
```

Each layer below lists what it does, its three most important functions, and one question a judge might ask.

---

## 1. vprobe: find the device (`vprobe.c`)

**What it does.** Read-only first contact: finds the virtio-crypto PCI device (1af4:1054), walks its capability list to locate the four virtio register windows in BAR4, and prints what the device says it can do.

| Function | Role |
|---|---|
| `main()` | `ThreadCtl(_NTO_TCTL_IO)`, `pci_device_find`, `pci_device_attach`, read the BARs |
| `try_cap()` | Recognise one vendor-specific (virtio) capability and record its BAR, offset and length |
| `map_bar()` | `mmap_device_memory()` a BAR so its registers can be read like memory |

**Why call `ThreadCtl(_NTO_TCTL_IO)` before anything else?**
`libpci` reads PCI config space with x86 port I/O inside *our* process, and the CPU refuses port I/O to a process without I/O privilege (it gets SIGSEGV). Forgetting this was our first bug.

---

## 2. libvcrypto: the driver (`vcrypto.c`, `vcrypto.h`)

**What it does.** A from-scratch virtio 1.x driver: reset, negotiate only `VERSION_1`, two split virtqueues in contiguous DMA memory (0 = data, 1 = control), MSI-X, `DRIVER_OK`, then sessions and AES-ECB/CBC. Several threads can have requests in flight at once (8 data, 4 control); an interrupt service thread delivers completions, with polling as a fallback (`VC_OPEN_POLL`, `VCRYPTO_POLL=1`, plugin `-o poll`). Bounds-checks what the device reports, and rejects requests that contradict their session.

| Function | Role |
|---|---|
| `open_locked()` (`vc_open`) | Bus mastering, reset → ACK → DRIVER → features → FEATURES_OK, MSI-X vector 0 for config + both queues, `vq_setup()` × 2, DRIVER_OK, reclaim leaked sessions (polled: 256 requests in a row), then start the IST and wait until it is attached |
| `slot_get()` / `slot_run()` | Take a free request slot; fill ITS descriptors, publish the avail index (release fence), ring the doorbell, sleep until that slot is done |
| `ist_main()` / `reap()` | `InterruptAttachThread` + `InterruptWait`; read the used ring (acquire fence) and match each completion to its slot by descriptor ID; unmask, then look again |
| `vc_cipher()` | One data request: header + IV + source (device reads), output + 1 status byte (device writes) |

**How do completions find the right waiter?**
Slot *k* always uses descriptors 5*k* … 5*k*+4, so the device's used entry (the chain's first descriptor) divided by 5 is the slot. The IST marks it done and wakes the waiters; each thread sleeps until *its* slot is done, so requests can finish in any order. One MSI-X vector serves both queues and config changes (NEEDS_RESET), and a 20 ms timer on `InterruptWait` is a safety net.

**Why does `vc_open()` destroy session IDs 0–255 when it starts?**
We measured that sessions, keys included, **survive a device reset**, so a `kill -9`'d process leaks them, and QEMU's table holds only 256. We are the *exclusive* PCI owner, so any session open at start-up belongs to a dead process. The stress test kills a client and checks all 256 come back.

---

## 3. devcrypto-virtio.so: the QNX plugin (`devcrypto-virtio.c`)

**What it does.** Puts the driver behind QNX's standard `/dev/crypto`: `devcrypto` loads it and it registers `CRYPTO_AES_ECB`, `CRYPTO_AES_CBC` and `CRYPTO_AES_CMAC`. Per client session: one device session per direction, CBC state carried between calls, CMAC subkeys reused while the key stays the same. It heals itself after device faults, stays correct when threads share a session (per-request state is kept per thread), and treats the device's 256 sessions as an LRU cache, so clients can keep any number of sessions open.

| Function | Role |
|---|---|
| `plugin_init()` | Check the device (`vc_open()` + `vc_close()`), then `devcrypto_plugin_register_algorithm()` for each algorithm; the device is really opened on first use (`ensure_open()`), after devcrypto has finished starting; with `devcrypto -D` (no daemonizing, as under SLM) `-o claim-at-init` claims it in init instead |
| `cipher_run()` | Split large buffers into 16 KiB device requests and carry the CBC IV between them |
| `mac_init()` | Reuse the existing CMAC state for the same key, otherwise derive new subkeys |

**Lesson: claim hardware only after the process has daemonized.**
`devcrypto` calls the plugin's init and then daemonizes, and `procmgr_daemon()` closes every file descriptor except stdin/stdout/stderr. libpci's connection to `pci-server` is one of those descriptors, and `pci-server` (a resource manager) cleans up after a client whose connection closes. So an attach and MSI-X set up in init are released a moment later. The plugin therefore only *checks* the device in init and claims it on first use; `devcrypto -D` (no daemonizing) keeps an init-time claim, which confirms the cause.

**Why a devcrypto plugin instead of your own resource manager?**
Clients get QNX's standard cryptodev API, and privileges stay separated: only `devcrypto` runs as root and owns the PCI device, while the ECUs are unprivileged processes that open `/dev/crypto`. (Each algorithm is registered by its `cryptodev.h` number in `.type`; the name is only a label.)

**Why devcrypto rather than a qcrypto plugin?**
QNX's qcrypto is a library (`libqcrypto`) that each program loads, plugins included, into its own process. A hardware device has one owner: our driver attaches the PCI device exclusively, so no second process can open it, and owning it needs root. A qcrypto plugin would therefore try to own the device inside every client process. `devcrypto` is a single server process that owns the device for all clients, which reach it through `/dev/crypto`. And because the device lives in the server, SLM can restart `devcrypto` after a crash while its clients keep running: the ECUs reconnect and their freshness counters continue.

**And for applications that use qcrypto?** (`qcrypto/qcrypto-vhsm.c`)
QNX's documentation recommends the qcrypto API for applications. A small qcrypto plugin, `vhsm`, bridges the two: it registers AES-ECB/CBC (128/192/256) and AES-CMAC under their OpenSSL names and forwards each operation over the cryptodev ioctls to `/dev/crypto`, so the device keeps a single owner. An application loads it for itself with `qcrypto_init(..., "vhsm")`; the system's qcrypto configuration is untouched. The plugin uses one `/dev/crypto` connection per process behind a lock, carries the CBC chaining value and partial blocks across calls (qcrypto adds and removes padding itself), and buffers a CMAC message until `final`. Keys come in through qcrypto's standard key import (served by the system's OpenSSL plugin); every cipher and MAC operation runs on the virtio-crypto device. If devcrypto dies (for example killed and restarted by SLM), a failed operation reopens `/dev/crypto`, re-creates its session from the stored key and is retried once, so the application's existing contexts keep working. `make run-qcrypto-test` checks it with the NIST and RFC vectors, and `make run-qcrypto-restart-test` kills devcrypto under SLM while the same contexts are in use.

---

## 4. CMAC on the device (`cmac.c`, `cmac.h`)

**What it does.** AES-CMAC (RFC 4493) with every AES block operation on the device: subkeys from one ECB encryption, the MAC from CBC with a zero IV. The host only shifts, pads and XORs. Incremental (`update`/`final`), like `devcrypto`'s MAC API.

| Function | Role |
|---|---|
| `vc_cmac_init()` | L = AES-K(0¹²⁸) on the device; K1 = L·x, K2 = K1·x (`dbl()`: shift left, XOR 0x87) |
| `vc_cmac_update()` | Send every block that is certainly not the last one to the device, chained through the running CBC value |
| `vc_cmac_final()` | Pad the held-back last block, XOR K1 or K2, one final CBC block = the tag |

**Why build CMAC from ECB and CBC instead of asking the device for a MAC?**
QEMU's builtin backend advertises MAC but returns `NOTSUPP`. It does support AES-ECB and AES-CBC, and CMAC is CBC-MAC plus two subkeys, so the device still does all the AES. `update` holds back the last block because only `final` knows whether it needs K1 (full) or K2 (padded).

---

## 5. libsecoc: message authentication (`secoc/secoc.c`, `secoc/secoc.h`)

**What it does.** AUTOSAR SecOC Profile 1 for an 8-byte CAN frame: `payload[4] | FV low byte | top 3 bytes of CMAC`, with the CMAC over `DataID (BE16) | payload | full 64-bit FV (BE64)`, computed through `/dev/crypto` with a zero IV.

| Function | Role |
|---|---|
| `secoc_protect()` | FV + 1, compute the CMAC, build the 8-byte frame |
| `secoc_reconstruct_fv()` | Full FV from the latest accepted FV and the 8 received bits (AUTOSAR rule) |
| `secoc_verify()` | Window check (latest < FV ≤ latest + window), then a constant-time 24-bit MAC compare; only an authentic frame advances the FV |

**Why authenticate the full 64-bit freshness value when only 8 bits are sent?**
Eight bits wrap every 256 frames, so a frame recorded 256 frames ago would be valid again. With the full counter in the MAC, an old frame that lands inside the window still fails. In the unit test, 48 of 1,000 replays passed the freshness check and only the MAC stopped them.

---

## 6. vbus: the simulated CAN bus (`secoc/vbus.c`, `secoc/vbus.h`)

**What it does.** A single-threaded QNX message-passing server (`name_attach("vbus")`). Senders `MsgSend` a frame and are released at once; listeners stay reply-blocked in RECV until a frame arrives. All listeners see one global order.

| Function | Role |
|---|---|
| `main()` | `MsgReceive` loop: connect and disconnect pulses, then HELLO / SEND / RECV / INFO / EOF |
| `broadcast()` | Hand one frame to every listener except its sender |
| `deliver()` | `MsgReply` straight to a waiting listener, or queue the frame; if the queue (1,024 frames) is full, drop the oldest and count it for that listener |
| `copy_of()` | Ground truth: is this attacker frame a byte-identical copy of a recent ECU frame? |

**Why does a bus frame have a `src` field when a real CAN bus has none?**
It is ground truth for *scoring* only: `vbus` stamps who really sent each frame so `ecu-rx` can count "attacks accepted" and "genuine rejected". The accept/reject decision uses the 8 data bytes alone. Without it, "100% of attacks rejected" couldn't be measured.

**What if the receiver falls behind?**
The bus drops the oldest frames in its queue and counts them per listener (`INFO`). A receiver that lost frames never saw part of the traffic, so `ecu-rx` prints `BUS OVERFLOW: N frames lost; results not valid for this run` and ends with `FAIL(environment)` (exit 3) instead of a security verdict. One more consequence: when the bus dropped a genuine frame, the attacker's exact copy of it is the first time the receiver sees that frame, and the receiver accepts it, correctly, because the counter is new. The score counts that as "relayed genuine (first delivery)", not as an accepted attack. A second copy is always rejected: `secoc_verify()` accepts a counter only if it is newer than the last accepted one, and the MAC covers the full counter.

---

## 7. The ECUs (`secoc/ecu-tx.c`, `secoc/ecu-rx.c`, `secoc/attacker.c`)

**What they do.**
- `ecu-tx` sends one secured frame every 10 ms.
- `ecu-rx` verifies every frame, counts accepted / rejected by the freshness check / rejected by the MAC check, and draws a live one-screen view (`-v`).
- `attacker` has no key. In rotation it replays the latest frame, replays an older one, and forges a frame (flips one payload bit and bumps the FV byte).
- `dashboard` is the demos' live view. It is read-only: it reads `ecu-rx`'s own `-v` screen (redirected to a file), vbus `INFO`, the `ecu-tx` and attacker logs, the demo's events and `/dev/crypto`, and never talks to the crypto path. `SECOC_DASH=0` gives the plain output, and the demos fall back to it if the dashboard can't run.

| Function | Role |
|---|---|
| `ecu-tx main()` | `timer_create` → pulse every 10 ms, SCHED_FIFO 20, `MsgReceivePulse` → `secoc_protect` → `vbus_send` |
| `ecu-rx main()` | `vbus_recv` → `secoc_verify` (the decision) → score against `src` → `draw()` |
| `attacker main()` | Sniff genuine frames and inject one attack after each |
| `dashboard main()` | Every redraw: parse `ecu-rx`'s last complete screen, ask vbus `INFO`, read the logs; between redraws check `/dev/crypto` (gone = restarting; back again, or a new inode = new instance) |

**Why does the attacker bump the FV byte when it flips a payload bit?**
Without it, the freshness check rejects the forgery and the MAC is never tested. With the next expected FV, **only the 24-bit MAC** stands between the forgery and acceptance, which is the real attack.

**Why are ~5% of old replays rejected by the MAC check, not the freshness check?** The frame carries only 8 bits of the counter, so a replay 240–255 frames old wraps back into the 16-value window and passes freshness; the MAC covers the full 64-bit counter, so the MAC check rejects it.

**How does the dashboard see a devcrypto restart without root?**
The dashboard runs as a normal user, so it watches `/dev/crypto`: the path disappears when devcrypto dies and comes back when SLM's new devcrypto registers it (usually with a new inode number). The dashboard checks it between redraws; RESTARTING is shown only while it is really gone, and a new instance is highlighted as "UP - RESTARTED by SLM".

---

## Bugs found by testing

28 fixes for bugs found by testing (some fixes cover several related defects): see docs/BUGS.md

---

## Evidence (all from runs on QNX 8.0 under QEMU)

| Test | Result |
|---|---|
| `vcrypto-test`: NIST SP 800-38A, RFC 4493, negative controls | 15/15 |
| `vcrypto-stress`: fuzzing against OpenSSL, edge cases, leaks, threads, `kill -9` recovery | 20/20 |
| `vcrypto-model`: random API sequences on the device, incl. real device faults, every return code checked | 0 failures in 600k+ ops |
| `vcrypto-devtest`: the same vectors and 40 KB buffers through `/dev/crypto` | 21/21 |
| `devcrypto-stress`: shared sessions, 16–32 client processes, 3,000 open/close cycles | 0 wrong results |
| `plugin-harness`: the plugin with injected device faults (host, ASan/UBSan) | 0 failures in 7M+ ops |
| `test-secoc-host`: FV rebuild, replays, all 64 single-bit flips (host, ASan/UBSan) | 18/18 |
| SecOC demo, 100,000 genuine frames at 1 ms, two receivers | 100,000 / 100,000 attacks rejected, 0 genuine rejected |

`tools/check-vectors.py` compares every test vector with the official NIST and RFC documents (22/22).
