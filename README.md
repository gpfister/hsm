# Open-Source USB Hardware Security Module (HSM)

Multi-repo workspace coordinating firmware, shared cryptographic libraries, host CLI tools, and air-gapped appliances for Hardware Security Module (HSM) operations. Currently targeting the **nRF52840 USB Dongle** (`PCA10059`), the system features dual-stage secure boot, dual USB CDC-ACM serial interfaces, cross-platform host administration tooling, and Cryptoki PKCS#11 support.

---

## Sub-Repositories

- **Embedded Firmware ([`hsm-ncs-firmware/`](file:///Users/gpfister/Development/Projects/gpfister/nrf52840-hsm/hsm-ncs-firmware))**: NCS v3.4.1 / Zephyr RTOS firmware targeting the nRF52840 USB Dongle (`PCA10059`) with dual-stage secure boot (B0 + MCUboot), dual-mode authentication (`auth_method_t`: PIN vs. 3-of-5 Shamir Secret Sharing), ARM CryptoCell CC310 hardware cryptography, dynamic BLE MAC address USB serial descriptor, and dual CDC-ACM interfaces (Console & AT protocol).
- **Host CLI & Administration ([`hsm-cli/`](file:///Users/gpfister/Development/Projects/gpfister/nrf52840-hsm/hsm-cli))**: Cross-platform Go CLI executable `gphsm` built with Cobra and Charm's Bubble Tea micro-components (`CGO_ENABLED=0` static binary on Linux/Windows, `CGO_ENABLED=1` on macOS). Features resource-oriented command hierarchy (`device`, `key`), dual-mode authentication, Yocto-compliant `pam_pwquality` PIN validation, masked PIN entry, animated DFU progress bars, homogeneous device migration safeguards, and multi-device disambiguation.
- **PKCS#11 Cryptographic Provider ([`hsm-pkcs11/`](file:///Users/gpfister/Development/Projects/gpfister/nrf52840-hsm/hsm-pkcs11))**: Cryptoki PKCS#11 v2.40 shared provider library `libgphsm` (`.dylib`, `.so`, `.dll`) for OpenSC, OpenSSL, and OpenSSH with dual-mode authentication and `CKF_PROTECTED_AUTHENTICATION_PATH` support.
- **Documentation & Knowledge Vault ([`hsm-obsidian/`](file:///Users/gpfister/Development/Projects/gpfister/nrf52840-hsm/hsm-obsidian))**: Centralized Obsidian documentation vault containing system architecture, ADRs, feature specifications, and session trajectories.
- **Air-Gapped Appliance Operating System ([`hsm-yocto-offgrid-rpi/`](file:///Users/gpfister/Development/Projects/gpfister/nrf52840-hsm/hsm-yocto-offgrid-rpi))**: Yocto 6.1 (Blacksail) air-gapped embedded Linux operating system for Raspberry Pi Zero 2 W / 3 / 4 / 5 (`piKMS` appliance) with kernel network stripping (IPv4/IPv6/PF_INET/PF_INET6 omitted, retaining AF_UNIX for local IPC), clean console (`tty1`), U-Boot network deactivation, session history deactivation in production (`HISTFILE=/dev/null`), targeted authentication persistence (`/data/etc` with real-time `hsm-persist-auth` synchronization), persistent home retention (`LABEL=homefs`), environment-conditioned hostnames (`piKMS` / `piKMS-dev`), dual-slot RAUC A/B updates, deterministic `/dev/tty.hsm*` driver, battery-backed HW-084 (DS3231) hardware Real-Time Clock on I2C-1 (Pins 1, 3, 5, 9), RTC-aware login time synchronization, native PAM first-login password enforcement, `/usr/local/bin/gphsm` executable, encapsulated `build/` repository layout, and atomic `make yocto-distclean` container volume automation.

---

## Key Capabilities & Architecture

### USB Device Identification & Deterministic Topology
- **Hardware BLE Address Serial Number**: Dynamically extracts the factory-burned 48-bit Bluetooth Device Address from Nordic Factory Information Configuration Registers (`NRF_FICR->DEVICEADDR[1:0]`), formatted as 12 hex digits (`%04X%08X`) for `iSerialNumber`.
- **Interface Protocol Tagging**: Linker-level USB descriptor traversal patches `bInterfaceProtocol` and IAD `bFunctionProtocol` to `0x01` (ITU-T V.250 AT command protocol per ADR-0013) for both Interface 0 and Interface 2, ensuring native zero-driver macOS `AppleUSBACMControl` dual enumeration.
- **Deterministic macOS Device Nodes**: macOS `AppleUSBCDC` driver synthesizes predictable BSD paths based on hardware serial and interface index:
  - `/dev/tty.usbmodem<BLE_ADDR>1`: Zephyr kernel console and logger (`cdc_acm_uart0`).
  - `/dev/tty.usbmodem<BLE_ADDR>3`: HSM AT command & crypto interface (`cdc_acm_uart1`).
- **Multi-Device Targeting & Disambiguation**: Connect multiple HSM USB dongles concurrently without collisions.
  - `gphsm device list` (or aliases `gphsm devices`, `ls`): Enumerate all connected dongles, BLE addresses, and port paths.
  - `gphsm <command> --serial <BLE_ADDR>` (shorthand `-s`) or `--port <PATH>` (`-p`).
  - Auto-discovery safety: When multiple dongles are plugged in without targeting flags, `gphsm` refuses ambiguous auto-discovery and returns an informative table of detected devices rather than guessing arbitrarily.
  - `export GPHSM_SERIAL=<BLE_ADDR>` (fallback: `NRF52840_HSM_SERIAL`) for CLI and PKCS#11 provider.
- **Dual-Mode Authentication & Session Unlock**:
  - `gphsm device init [--mode pin|shamir]`: Initialize with enterprise-grade `pam_pwquality` PIN or 3-of-5 Shamir Secret Sharing threshold ceremony.
  - `gphsm unlock [--pin <pin>]` (alias `gphsm auth`): Auto-detects device mode and prompts for masked PIN or executes custodian ceremony.
- **Factory Reset Zeroization & Safeguards**:
  - `gphsm device reset [-y/--yes]`: Irreversible hardware factory reset zeroizing all 32 CryptoCell CC310 keys, wiping Shamir Secret Sharing master secrets from RAM and NVS, and reverting device to unconfigured state (LED breathing BLUE).
  - Protected by interactive stdin confirmation prompt `(yes/no)` or `-y`/`--yes` bypass for CI/CD scripting.
- **Firmware DFU Streaming (`AT+DFU_INFO?`, `AT+DFU_CHUNK`, `AT+DFU_APPLY`)**:
  - Native streaming DFU protocol allowing chunked firmware uploads (256 bytes per chunk) into the secondary MCUboot partition slot with 4-byte flash word boundary alignment, automatic signature validation, and deferred reboot swap.
  - Fully integrated into `gphsm device firmware update --file <path>` with animated Bubble Tea progress bar and headless fallback.
- **Air-Gapped Appliance (piKMS) & Stealth Console Hardening**:
  - Environment-conditioned appliance hostname: `piKMS` for production images (`hsm-image-prod`), `piKMS-dev` for development images (`hsm-image-dev`), across rootfs configurations, prompt banners, and network-isolated `/etc/hosts`.
  - Complete kernel network stripping: All IPv4 and IPv6 network protocol stacks (`# CONFIG_INET is not set`, `# CONFIG_IPV6 is not set`) and Netfilter packet filtering (`# CONFIG_NETFILTER is not set`, `# CONFIG_NF_TABLES is not set`) completely eliminated from the Linux kernel. No network protocol families (`PF_INET`, `PF_INET6`) are registered, rendering user-space packet filtering (`nftables`) obsolete and purged from the rootfs.
  - Local IPC retention: Base networking (`CONFIG_NET=y`) and UNIX domain sockets (`CONFIG_UNIX=y`, `AF_UNIX`) strictly preserved for essential local system IPC (`systemd`, `udev`).
  - Secondary bootloader network elimination: U-Boot network subsystems and commands (`CONFIG_NET`, `CONFIG_CMD_DHCP`, `CONFIG_CMD_PING`) completely stripped via `no-net.cfg`.
  - Clean console & stealth boot: Raspberry Pi boot logos suppressed (`# CONFIG_LOGO is not set`, `logo.nologo`), systemd startup notifications and watchdog chatter suppressed on HDMI console `tty1` (`10-clean-console.conf`, `20-quiet-console.conf`, `loglevel=0`).
  - HW-084 (Maxim DS3231SN) battery-backed Real-Time Clock on primary hardware I2C-1 (Pins 1, 3, 5, 9 via Waveshare USB HAT (B) passthrough) ensures reliable calendar time without NTP for X.509 certificates, RAUC bundle verification, and PKCS#11 tokens.
  - In-kernel early boot clock recovery via `CONFIG_RTC_DRV_DS1307=y` and `CONFIG_RTC_HCTOSYS=y` sets kernel `CLOCK_REALTIME` before systemd launches (<50ms).
  - Operator login prompt detects `/dev/rtc0`: displays `[OK] Hardware RTC detected (/dev/rtc0): active and synchronized` and allows `[Enter]` to retain hardware time, with transactional setuid `hsm-set-date` updating both kernel and RTC registers when calibrating.
  - Streamlined operator UX: Native Linux PAM (`pam_pwquality`) enforces password complexity upon initial login via shadow expiration (`sp_lstchg=0`), followed by a streamlined keyboard layout and locale setup wizard.
  - Session history deactivation in production: Interactive bash command history is completely deactivated in production (`HSM_DEV_MODE=0`) via `/etc/profile.d/99-hsm-history.sh` (`HISTFILE=/dev/null`, `HISTSIZE=0`, `HISTFILESIZE=0`, `set +o history`) to prevent credential or key leakage; development mode (`HSM_DEV_MODE=1`) retains standard bash history.
  - Executable standardization: The CLI is deployed strictly as `/usr/local/bin/gphsm` without any legacy `hsmutil` symlink, operating under dedicated unprivileged user `hsmutil`.
- **Targeted Authentication Persistence & Volatile Storage Architecture**:
  - Read-only rootfs preservation: System root filesystem remains 100% read-only with ephemeral RAM-only tmpfs overlay on `/etc` (`/run/overlay/etc-upper`), preserving RAUC A/B update isolation without risk of configuration drift.
  - Filesystem volume labeling: Standardized label mounts for persistent ext4 partitions (`LABEL=data` on `/data` and `LABEL=homefs` on `/home`), eliminating reliance on static MMC device node indices.
  - Targeted credential persistence (`/data/etc`): Dedicated secure directory `/data/etc` (mode `0700`, `root:root`) stores user credentials (`shadow`, `passwd`, `group`, `gshadow`) across reboots, seeded on first boot and restored into the active `/etc` overlay on subsequent boots with strict mode and ownership enforcement (`0400 root:shadow`, `0644 root:root`) with corruption fallback.
  - Real-time synchronization: Systemd path unit `hsm-persist-auth.path` and service `hsm-persist-auth.service` monitor `/etc/{shadow,passwd,group,gshadow}` for modifications, atomically staging temporary files, rotating `.bak` backups, and executing filesystem `sync` flushes.
  - Shutdown flush hook: Oneshot `ExecStop=/usr/local/bin/hsm-sync-auth.sh` ensures all pending credential updates in memory are flushed to persistent MMC storage prior to filesystem unmount.
  - Persistent home directory preservation: Persistent `/home` partition retains operator home directories, SSH configurations, and wizard completion markers without ephemeral tmpfs shadowing of `/home/hsmutil`.
- **Hierarchical Clean & Distclean Automation**:
  - Encapsulated subrepo build architecture: External Kas layer repositories are cloned into `build/repos/`, downloads are cached in `build/downloads/`, and BitBake shared state is stored in `build/sstate-cache/`, keeping the sub-repository root clean and tidy.
  - Predictable two-tier clean semantics: `clean` targets purge build outputs (`build/tmp`) while preserving downloaded sources, sstate caches, and layer clones.
  - Subrepo `make distclean` and root `make distclean` / `make yocto-distclean` perform complete clean-slate purges, removing the entire encapsulated `build/` tree and pruning the Docker/Podman container volume (`rpi_yocto_hsm_tmp`).

---

## Quick Start

### Root Orchestration Commands

```bash
# Display help and target list
make help

# Check status across all sub-repositories and branches
make status

# Build production firmware with sysbuild and MCUboot signing
make firmware-build

# Program device via Segger J-Link (S/N: 802007333)
make firmware-flash

# Build gphsm host executable
make cli-build

# Cross-compile gphsm for all 5 target architectures
make cli-build-all

# Build libgphsm PKCS#11 shared library provider
make libpkcs11-build

# Run libgphsm PKCS#11 unit tests
make libpkcs11-test

# Build development or production air-gapped OS image via Kas
make yocto-build-dev
make yocto-build-prod

# Build signed RAUC A/B update bundle
make yocto-bundle

# Clean Yocto build directory (preserves downloads and sstate cache)
make yocto-clean

# Distclean Yocto: purges build, caches, layers, and container volume
make yocto-distclean

# Nuclear workspace distclean across all sub-repos and root
make distclean
```

### Parallel Development & Git Worktrees

The workspace provides unified multi-repository worktree orchestration, enabling multiple features, bugfixes, or experiments to be developed in parallel without switching branches in your main checkout:

```bash
# List all active worktrees across workspace and sub-repositories
make worktree-list   # or 'make wt'

# Create a parallel worktree across root and all sub-repos (in .worktrees/<name>)
make worktree-add NAME=feature-crypto

# Switch to the parallel worktree
cd .worktrees/feature-crypto

# Remove worktree and clean up git references when finished
make worktree-rm NAME=feature-crypto
```

### Multi-Dongle Discovery

```bash
# List all connected HSM USB dongles
./hsm-cli/bin/gphsm device list

# Query specific dongle by hardware BLE address
./hsm-cli/bin/gphsm device info -s FD54E793A75540C9
```
