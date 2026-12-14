# vHSM for QNX

**QNX 8.0 · x86_64 QEMU target · built with `qcc` (QNX SDP 8.0) · Apache-2.0**

A from-scratch QNX 8.0 driver for QEMU's virtio-crypto device, offered to every QNX process through QNX's own `/dev/crypto` service, and used by an AUTOSAR SecOC-style CAN demo. The driver brings the device up from PCI, runs AES on it with several requests in flight, and takes its completions from an MSI-X interrupt service thread (polling is a fallback). A plugin for QNX's `devcrypto` puts it behind the standard cryptodev API: AES-ECB, AES-CBC and AES-CMAC run on the device, so unprivileged processes get hardware-style crypto without owning any hardware. On top, two simulated ECUs exchange CAN frames authenticated with AES-128-CMAC (24-bit MAC + 8-bit freshness); an attacker on the same bus replays and tampers with every frame, and every attack is rejected while every genuine frame is accepted, at a 1 ms configured send interval and through a crash-and-restart of the crypto service under QNX's System Launch and Monitor.

**Demo video:** [https://youtu.be/_WxF5Nkg3Ts](https://youtu.be/_WxF5Nkg3Ts)

## For judges

One row per official judging criterion (equal weight): what answers it, and where to see it.

| Criterion | What we built | Where to see it |
|---|---|---|
| Technological Implementation | A from-scratch QNX 8.0 virtio 1.x driver (PCI bring-up, split virtqueues in physical DMA memory, MSI-X with an interrupt service thread, several requests in flight, polling fallback) behind a `devcrypto` plugin, tested by 8 on-target suites in both completion modes, 4 host suites and fault injection on the real device. | `vcrypto.c` (`open_locked`, `slot_run`, `reap`, `ist_main`), `devcrypto-virtio.c`; `make run-suites MODE=irq` and `MODE=poll`; "Test results" below; [video 1:01 attack demo](https://youtu.be/_WxF5Nkg3Ts?t=61) |
| Design | Layered so each part has one job: driver library → `devcrypto` plugin → standard `/dev/crypto` → libsecoc. Only `devcrypto` runs as root and owns the device; the ECUs are unprivileged. The plugin treats the device's 256 sessions as a cache, heals itself after device errors, and claims the device only where it can keep it: after `devcrypto` has daemonized, or at start-up when SLM runs it in the foreground. It is a `devcrypto` plugin rather than a qcrypto plugin because the device has a single owner: `devcrypto` is one server process that owns it, while qcrypto is a library loaded into every client process, and SLM can restart the server without restarting its clients. Applications that use qcrypto still reach the device: a small qcrypto plugin forwards to `/dev/crypto`. | `docs/WALKTHROUGH.md` (why each part is built that way, incl. "Why devcrypto rather than a qcrypto plugin?"); "Where QNX is used" below; `secoc/vhsm-slm.xml`; [video 0:26 architecture](https://youtu.be/_WxF5Nkg3Ts?t=26) |
| Potential Impact | AUTOSAR SecOC-style CAN authentication (AES-128-CMAC, 24-bit MAC + 8-bit freshness) with the crypto offloaded through the OS's standard service: 20,000/20,000 attacks rejected and 0/20,000 genuine frames rejected at a 1 ms configured send interval, and 0 genuine frames rejected across a `kill -9` of the crypto service with SLM restarting it. Any QNX program can use the device through `/dev/crypto`, and a codelab, submitted to QNX's codelab collection ([qnx/codelabs PR #147](https://github.com/qnx/codelabs/pull/147)), shows how to write such a plugin. | `make run-secoc`, `make run-slm-demo`; `secoc/`; `docs/codelab/`, [codelab PR #147](https://github.com/qnx/codelabs/pull/147); [video 0:00 the problem](https://youtu.be/_WxF5Nkg3Ts?t=0) |
| Innovation & AI Creativity | We found no prior virtio-crypto driver for QNX. SecOC's AES-CMAC is computed on the crypto device, built from its AES-ECB and AES-CBC. AI is our development tool, not part of the product: Claude Code (Anthropic's AI coding assistant) was used for design discussion, writing and reviewing the driver, plugin, SecOC code, tests and tools, debugging on the target, and drafting documentation. With it we ran a test campaign against our own code (model-based testing, differential fuzzing against OpenSSL, a host harness with fault injection, fault injection on the real device) that found bugs in our code: 28 fixes for bugs found by testing (some fixes cover several related defects): see docs/BUGS.md; fault injection on the device now gives 0 wrong results. Every result comes from runs on the QNX target. | `cmac.c`; `docs/BUGS.md`; `tests/`, `vcrypto-stress.c`; "Test results" and "AI assistance" below; [video 1:38 crash recovery](https://youtu.be/_WxF5Nkg3Ts?t=98) |

Found a crash bug in QEMU's virtio-crypto backend while testing and wrote the fix: https://gitlab.com/qemu-project/qemu/-/work_items/5156 (patches posted to qemu-devel: https://lore.kernel.org/qemu-devel/cover.1797244173.git.adityasinghv05@gmail.com/).

## Where QNX is used

| QNX technology | File / function | Test that exercises it |
|---|---|---|
| PCI server and libpci (`pci_device_find`, `pci_device_attach` exclusive, `pci_device_read_ba`, config-space reads) | `vcrypto.c` `open_locked()`, `vprobe.c` | `vcrypto-test`, every suite |
| MSI-X capability module (`pci_device_read_cap`, `pci_device_cfg_cap_enable`, `cap_msix_unmask_irq_entry`, `pci_device_read_irq`) | `vcrypto.c` `msix_setup()` | `vcrypto-test` (prints the mode), `make run-suites MODE=irq` |
| Interrupt service thread (`InterruptAttachThread`, `InterruptWait`, `InterruptUnmask`, `TimerTimeout`) | `vcrypto.c` `ist_main()` | `vcrypto-stress` T14/T17 (threads), `vcrypto-model`, `devcrypto-stress` |
| I/O privileges (`ThreadCtl(_NTO_TCTL_IO)`) | `vcrypto.c` `open_locked()` | every device suite |
| Physical DMA memory (`mmap` `MAP_PHYS`, `mem_offset64`) and device memory (`mmap_device_memory`) | `vcrypto.c` `dma_alloc()`, `map_cap()` | every device suite |
| `ClockCycles` / `SYSPAGE_ENTRY(qtime)` for request timeouts | `vcrypto.c` `slot_run()` | `vcrypto-model` (device breaks and timeouts) |
| `devcrypto` plugin API (`devcrypto_plugin_ops`, `devcrypto_plugin_register_algorithm`, cipher/MAC/digest ops) | `devcrypto-virtio.c` | `vcrypto-devtest` 33/33, `devcrypto-stress` |
| `/dev/crypto` cryptodev ioctls (`CIOCGSESSION`, `CIOCCRYPT`) via `libdevcr-ioctl` | `secoc/secoc.c` `dc_connect()`, `vcrypto-devtest.c`, `tests/devcrypto-stress.c` | `vcrypto-devtest`, `devcrypto-stress`, SecOC demo |
| qcrypto plugin API (`qcrypto_plugin_ops`, `register_algorithm`, cipher and MAC operations) and the qcrypto client API | `qcrypto/qcrypto-vhsm.c` (bridge to `/dev/crypto`), `qcrypto/qcrypto-vhsm-test.c`; keys via qcrypto's standard key import (served by the system's OpenSSL plugin); every cipher and MAC operation runs on the virtio-crypto device | `make run-qcrypto-test` 62/62, `make run-qcrypto-restart-test` |
| Message passing (`name_attach`, `MsgReceive`, `MsgReply`, `MsgError`, `name_open`, `MsgSend`) | `secoc/vbus.c`, `secoc/vbus.h` (simulated CAN bus) | SecOC demo (every frame crosses it) |
| Timers delivering pulses (`timer_create` + `SIGEV_PULSE_INIT`, `ChannelCreate`, `ConnectAttach`, `MsgReceivePulse`) and `SCHED_FIFO` | `secoc/ecu-tx.c` | SecOC demo at 10 ms and 1 ms |
| System Launch and Monitor (SLM) restarting the crypto service | `secoc/vhsm-slm.xml`, `secoc/slm-restart-demo.sh` | `make run-slm-demo` |
| slog2 logging (through `devcrypto_info`/`devcrypto_warn`) | `devcrypto-virtio.c` | read with `slog2info` in the suites |
| Toolchain: `qcc -Vgcc_ntox86_64`, target image from `mkqnximage` | `Makefile` | `make all` |

## Quickstart (from a fresh clone)

### Before you start

- **Shell.** Run every command below in **bash with the QNX SDP environment sourced** (`source ~/qnx800/qnxsdp-env.sh`; here the SDP is in `~/qnx800`). Run the `mkqnximage` commands from your image directory. Needed on the host: QEMU 8 or newer, and for the host tests gcc with ASan/UBSan and the OpenSSL development files.
- **Target image.** A QNX 8.0 x86_64 QEMU image made with `mkqnximage`. The demos need on the target: `devcrypto`, `libdevcr-ioctl`, `slm`, `sudo` and `pidin`, plus `libqcrypto` and its OpenSSL plugin for the qcrypto tests. A default `mkqnximage` image has `pidin` and qcrypto but **not** `devcrypto`, `libdevcr-ioctl`, `slm` or `sudo`; `--slm=yes` adds SLM. Don't build the image with `--cryptodev=yes`: that gives the system its own `/dev/crypto` at boot, which conflicts with ours. Everything here was tested on the author's customised QNX 8.0 QEMU image, which has all of these.
- **VM address.** `mkqnximage --getip` (in the image directory) prints it. If it prints nothing, look the VM's MAC address up in your DHCP leases (with libvirt: `virsh net-dhcp-leases default`). Use it as `VM=qnxuser@<vm-ip>` below.
- **ssh key login** for that user (for example `ssh-copy-id qnxuser@<vm-ip>`): every target runs ssh and scp several times.
- **Passwordless sudo** for that user: the targets run `sudo` over non-interactive ssh (the driver needs root to own the PCI device). For example a sudoers rule `qnxuser ALL=(ALL) NOPASSWD: ALL`.
- **An interactive terminal of at least 80×24** for `make run-secoc` and `make run-slm-demo` (they use `ssh -t` and draw a live dashboard).
- `make run-suites` takes several minutes.
- **Any order.** Every `run-*` target first stops whatever an earlier target started on the VM (only the processes it recorded in `/tmp/vhsm.pids`, never by name), so they can run in any order. `make stop VM=...` does that on its own.

1. Give the VM a virtio-crypto device. In the `mkqnximage` directory add this to `local/snippets/qemu_options.custom`, then rebuild and start the VM with `mkqnximage --clean --run` (a plain `--run` reuses the previous build, and the device would be missing):
   ```
   -object cryptodev-backend-builtin,id=cd0 -device virtio-crypto-pci,cryptodev=cd0
   ```
   Verified on a new `mkqnximage` directory: with `--clean --run` the guest lists the device (`1af4/1054` in `pci-tool -v`).
2. Clone and build (QNX tools need bash with the SDP environment):
   ```
   git clone https://github.com/Aditya2514/vhsm-qnx.git && cd vhsm-qnx
   bash -c 'source ~/qnx800/qnxsdp-env.sh && make all devcrypto-virtio-faulty.so'
   ```
3. Check the device and the driver (replace the address with your VM's):
   ```
   make run-vprobe VM=qnxuser@<vm-ip>          # finds 1af4:1054, prints its capabilities
   make run-vcrypto-test VM=qnxuser@<vm-ip>    # 15 tests incl. NIST SP 800-38A and RFC 4493 vectors
   ```
4. Run everything, or the demos:
   ```
   make run-suites VM=qnxuser@<vm-ip> MODE=irq     # MODE=poll for the polling fallback
   make run-secoc VM=qnxuser@<vm-ip> N=10000       # live dashboard: genuine vs attack frames
   make run-slm-demo VM=qnxuser@<vm-ip>            # devcrypto killed mid-run, SLM restarts it
   make run-qcrypto-test VM=qnxuser@<vm-ip>        # qcrypto API -> /dev/crypto -> device (62 checks)
   make run-qcrypto-restart-test VM=qnxuser@<vm-ip> # qcrypto contexts survive a devcrypto restart
   make run-stress VM=qnxuser@<vm-ip> SECS=60       # mixed load on one devcrypto, then kill -9 under SLM
   make stop VM=qnxuser@<vm-ip>                    # stop what the targets started (they also do it first)
   ```
   Both demos show a live terminal dashboard (`secoc/dashboard.c`) when run in a terminal of at least 80×24. It is read-only: it reads `ecu-rx`'s own counter screen, vbus `INFO`, the `ecu-tx` and attacker logs, the demo's events and `/dev/crypto` (present, or a new instance after a restart), and never touches the crypto path. It shows counts only. Set `SECOC_DASH=0` for the plain output; the demos also fall back to it on their own if the dashboard can't run.
5. Host tests (Linux gcc, ASan/UBSan, OpenSSL dev files): `bash -c 'source ~/qnx800/qnxsdp-env.sh && make host-test'`

To use the plugin yourself: run `make stop` first (nothing may still use the old files), copy the plugin and the helper script to the target, start devcrypto detached through the helper (it records the pid), and stop it again with `make stop`:
```
scp devcrypto-virtio.so tools/vhsm-ctl.sh qnxuser@<vm-ip>:/tmp/
ssh qnxuser@<vm-ip> 'sh /tmp/vhsm-ctl.sh start /tmp/devcrypto-virtio.so'
make stop VM=qnxuser@<vm-ip>
```
Options go before the plugin: `-o poll` selects polling; with `devcrypto -D`, as under SLM, `-o claim-at-init` claims the device at start-up instead of on first use. While it runs, any program linked with `-ldevcr-ioctl` can use AES-ECB/CBC/CMAC through `/dev/crypto`.

## Test results

All from runs on QNX 8.0 under QEMU on 2026-12-12, in both completion modes (MSI-X interrupt thread and polling) unless noted.

| Suite | What it checks | Result |
|---|---|---|
| `vcrypto-test` | Bring-up, NIST SP 800-38A AES-ECB/CBC vectors, RFC 4493 CMAC vectors, negative controls | 15/15 |
| `vcrypto-stress` | Differential fuzzing vs OpenSSL, edge cases, device reset and recovery, session leaks, threads | 20/20 |
| `vcrypto-model` | 30,000 random operations checked against a model of the library contract and OpenSSL, with 104 forced device breaks | 0 failures |
| `vcrypto-devtest` | The plugin through `/dev/crypto`: every algorithm, key sizes, bad arguments, SHA-256/HMAC vectors | 33/33 |
| `qcrypto-vhsm-test` | The qcrypto bridge through the qcrypto API: NIST SP 800-38A AES-ECB/CBC (128/192/256, encrypt and decrypt, in one call and in pieces), RFC 4493 and NIST SP 800-38B AES-CMAC, padding round trips, 8 threads at once | 62/62 |
| qcrypto restart test | `kill -9` of devcrypto under SLM while one qcrypto application keeps using the same AES-CBC and AES-CMAC contexts (NIST SP 800-38A F.2.1, RFC 4493), 3 runs, MSI-X mode | each run: 0 wrong, 0 failed, the contexts reconnected and kept working |
| `devcrypto-stress` | 2,000 open/use/close cycles; one session shared by many threads (CBC, CMAC, HMAC); 16 concurrent processes | 0 wrong results, 0 errors |
| Fault injection | Plugin build that breaks the real device every 50th request, under shared-session and 8-process load (3,251 and 3,214 forced resets in two runs from a fresh clone) | 0 wrong results, 0 errors |
| SecOC demo, 10 ms configured send interval | 10,000 genuine frames, an attack after each (replay-latest, replay-old, tamper) | 10,000/10,000 attacks rejected, 0/10,000 genuine rejected |
| SecOC demo, 1 ms configured send interval | 20,000 genuine frames, 20,000 attacks | 20,000/20,000 attacks rejected, 0/20,000 genuine rejected |
| Mixed load (`make run-stress`) | 8 `devcrypto-stress` processes, shared CBC and CMAC sessions, the qcrypto test in a loop and SecOC at 10 ms, all on one devcrypto at once; then `kill -9` of devcrypto under SLM while SecOC and a qcrypto application both run | 0 wrong results, 0 errors, all attacks rejected, 0 genuine rejected, both clients recovered |
| SLM crash recovery | `kill -9` of devcrypto mid-run, 3,000 frames at 10 ms, 3 runs (devcrypto `-D -o claim-at-init` under SLM) | 1 restart and 1 reconnect per run. Frames dropped by the sender while the service was down: a few frames (2–4 across runs), 0 genuine rejected. All attacks rejected (2,997 / 2,998 / 2,997). |
| Host: `sha256-test` | NIST and RFC 4231 vectors, 20,000 random messages vs OpenSSL | 12/12 |
| Host: `test-secoc-host` | Freshness reconstruction and window edges, 100,000 genuine frames, replays, single-bit flips, wrong key / Data ID, frame layout | 18/18 |
| Host: `cmac-fuzz` | Incremental CMAC with random update splits vs OpenSSL | 12,000 MACs, 0 mismatches |
| Host: `plugin-harness` | The plugin against a mock device with fault injection, 3 × 200,000 operations | 0 failures, 0 sessions leaked |

`tools/check-vectors.py` compares the test vectors in `vcrypto-test.c` with the published NIST and RFC documents.

## Limitations

- **Not a real HSM.** The "hardware" is QEMU's virtio-crypto device with its built-in software backend: keys live in the QEMU process on the host. The project shows the driver, OS integration and protocol side; it is not a security boundary against the host.
- **The simulated CAN bus is finite.** `vbus` queues up to 1,024 frames per receiver and drops the oldest when a receiver falls behind (for example 1 ms frames on top of heavy crypto load). The demo then reports `BUS OVERFLOW: N frames lost; results not valid for this run` and `FAIL(environment)` instead of a security verdict.
- **What the device does.** We use its AES-ECB and AES-CBC; it offers no hash or MAC service. AES-CMAC is built from the device's AES-ECB and AES-CBC (the host only shifts, pads and XORs). SHA-256 and HMAC-SHA256 are computed in software inside the plugin and are registered with "(software)" in their names.
- **One owner.** One process owns the device (exclusive PCI attach): `devcrypto` with our plugin, or one test program. The device has 256 sessions; the plugin treats them as a cache, so clients can hold more.
- **Interrupts.** One MSI-X vector is shared by both queues and configuration changes. No IOMMU is used; DMA buffers are physically contiguous memory.
- **SecOC demo scope.** Profile 1 only; the CAN bus is simulated with QNX message passing; the demo key is compiled in (`secoc/demo-key.h`), there is no key management; freshness counters are not persisted across ECU restarts.
- **Recovery cost.** After the crypto service restarts, the first requests wait while the device is set up again, so the sender drops a few frames (2–4 across runs), 0 genuine rejected; it never sends unauthenticated ones.
- **Tested environment.** QNX 8.0 x86_64 on QEMU only; no physical hardware.
- **QEMU deprecation.** QEMU deprecated the virtio-crypto device and cryptodev backends in 11.2 (no removal date announced). Only libvcrypto is device-specific; the devcrypto plugin structure, qcrypto bridge, SecOC demo and SLM recovery apply unchanged to a hardware crypto engine with its own driver.

## AI assistance

This project was developed with extensive help from Claude Code (Anthropic's AI coding assistant). It was used for design discussion, for writing and reviewing the driver, plugin, SecOC code, tests and tools, for debugging on the target, and for drafting documentation including this README. Every result above comes from running the code on the QNX target; the author is responsible for the submission and walks through all of it in `docs/WALKTHROUGH.md` and the demo video.

## Repository layout

| Path | Contents |
|---|---|
| `vprobe.c`, `vcrypto-init.c` | Read-only PCI probe; minimal bring-up (steps 1-2) |
| `vcrypto.c`, `vcrypto.h` | The driver library (libvcrypto) |
| `cmac.c`, `cmac.h`, `sha256.c`, `sha256.h` | CMAC on the device; software SHA-256/HMAC |
| `devcrypto-virtio.c` | The `devcrypto` plugin |
| `secoc/` | libsecoc, the vbus CAN simulation, ECUs, attacker, live dashboard, demo and SLM scripts |
| `qcrypto/` | qcrypto plugin that forwards to `/dev/crypto`, and its test |
| `vcrypto-test.c`, `vcrypto-stress.c`, `vcrypto-devtest.c`, `tests/` | On-target and host test suites |
| `tools/` | `run-suites.sh`, `vhsm-ctl.sh` (start / stop on the target by recorded pid), `testvm.sh`, `check-vectors.py`, `gen-codelab.py`, `extract-codelab.py` |
| `docs/WALKTHROUGH.md` | Code walkthrough |
| `docs/BUGS.md` | 28 fixes for bugs found by testing (some fixes cover several related defects) |
| `docs/codelab/` | Codelab "Write a devcrypto plugin backed by a virtio device on QNX 8.0" (claat format), submitted as [qnx/codelabs PR #147](https://github.com/qnx/codelabs/pull/147), and its dry run |
| `examples/devcrypto-mini/` | The codelab's minimal plugin (AES-CBC) and `/dev/crypto` client |

## License

Apache-2.0, see `LICENSE`.
