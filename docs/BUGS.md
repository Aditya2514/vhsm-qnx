# Bugs found by testing

All in our own code: 28 fixes for bugs found by testing (some fixes cover several related defects). One row per fix. Tests named here are in this repository (see the README's "Test results"), except where a check is marked as manual.

| # | What broke | Found by | Fix |
|---|---|---|---|
| 1 | `vprobe` could not read PCI config space | First run of `vprobe` on the target | `ThreadCtl(_NTO_TCTL_IO)` before any libpci config access |
| 2 | Sessions (keys included) of a crashed owner stayed on the device; 256 leaks locked everyone out | Stress testing | `vc_open` destroys ids 0..255; `vc_close` destroys every tracked session |
| 3 | Not thread-safe: the CMAC scratch buffer was shared by all contexts | Stress testing | One mutex around public calls; scratch buffer per context |
| 4 | DMA memory and BAR mappings leaked on close and on failed opens | Stress testing | Freed and unmapped on close and on every failure path |
| 5 | A CBC request without an IV was accepted and continued from the previous request's chaining state | Stress testing | `vc_cipher` requires a 16-byte IV for CBC and none for ECB |
| 6 | A request whose algorithm or direction contradicted its session ran with the session's settings | Stress testing | Such requests are rejected |
| 7 | After a timeout, a late completion could be returned as the answer to a new request | Stress testing | Timeout / NEEDS_RESET / bad used id mark the driver broken until reset |
| 8 | Device errors and argument errors shared one error code | Stress testing | Separate `VC_E_IO` and `VC_E_ARG` |
| 9 | The byte count reported by the device and the capability windows were not checked; plaintext stayed in DMA memory | Stress testing | Both checked; DMA buffers wiped after use |
| 10 | vbus merged two ECUs of one process into one client (frames not delivered) | Manual misuse tests on the VM | Clients keyed by (scoid, coid); BYE message |
| 11 | vbus: RECV from a non-listener hung; a second RECV orphaned the first; SEND/EOF before HELLO counted as attacks; the attacker could end the test | Manual misuse tests on the VM | EPERM / EBUSY answers; EOF accepted from ECUs only |
| 12 | `ecu-tx -p 1000` hung: invalid timer value, error ignored | Manual misuse tests on the VM | Period split into sec/nsec, `timer_settime` checked, options validated |
| 13 | `ecu-rx -W 0` silently rejected every frame | Manual misuse tests on the VM | Window must be 1..255 |
| 14 | Ctrl-C on `secoc-demo.sh` left vbus and the ECUs running | Manual misuse tests on the VM | Everything runs in the background with `wait` + trap cleanup |
| 15 | Plugin recovery forgot both directions' sessions; a still-valid one leaked | `tests/host/plugin-harness.c` | Only the failed session is forgotten |
| 16 | ABA: a dead session handle addressed the next session that got the same device id (its key, its data) | `tests/vcrypto-model.c` (ABA check) | Handles carry a serial number; dead handles get `VC_INVSESS` |
| 17 | Two threads sharing one `/dev/crypto` session got wrong results (one thread's IV overwrote the other's) | `tests/devcrypto-stress.c` (shared) | Per-request state kept per thread, per-context mutex |
| 18 | Opening and closing sessions in a loop ran the device out of sessions | `tests/devcrypto-stress.c` (churn) | Device sessions are an LRU cache with batch eviction |
| 19 | Key sizes the device rejects were accepted at session creation | `tests/devcrypto-stress.c` | Non-AES key sizes rejected up front |
| 20 | Recovery gave up too early when several processes hit device faults | Fault injection on the real device | More recovery retries per call |
| 21 | Receivers waited forever if the sender died | Manual kill tests (`kill -9` mid-run) | `vbus_recv_timeout()`; receivers stop when the bus goes silent |
| 22 | SHA-256: every message after the first on a session was wrong (`final` wiped the state) | `tests/devcrypto-stress.c`, plugin harness | `final` re-initialises the state |
| 23 | MSI-X: no interrupt arrived (the table entry was left masked), so completions waited for the interrupt thread's safety-net timer | First stress runs in MSI-X mode, then a manual check of interrupt counts | The entry is unmasked explicitly at open |
| 24 | With several requests in flight, a completion arriving while the interrupt was masked was not collected | `vcrypto-stress` (threads), `vcrypto-model` | Collect, unmask, collect again |
| 25 | A destroy finishing after the device reused the id could match the new session's tracking entry | `vcrypto-stress` (threads, leak check) | Tracking matches device id and serial |
| 26 | A wrong-direction request on a broken device returned "I/O error" instead of "bad argument" | `vcrypto-model` | Argument and handle errors reported first |
| 27 | The plugin claimed the device in init, before `devcrypto` daemonized, so the claim and MSI-X were released | `make run-suites` (SecOC at a 1 ms configured send interval failed in MSI-X mode) | Device claimed on first use |
| 28 | Device bring-up in MSI-X mode was slow (one interrupt per request of the 256-id cleanup), so more frames were dropped after an SLM restart | SLM restart demo | Cleanup polled; interrupt thread started after it |
