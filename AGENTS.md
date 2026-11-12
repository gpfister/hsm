# AGENTS.md — Hardware Security Module (HSM) Workspace Coordinator

Welcome to the **HSM Workspace Coordinator**. This multi-repository workspace coordinates an open-source, dual-stage secure boot Hardware Security Module (HSM) ecosystem compatible with the YubiHSM 2 API. Target hardware implementations (such as the nRF52840 USB Dongle `PCA10059`) integrate firmware built with the nRF Connect SDK (NCS), cross-platform host CLI/TUI management tooling (`gphsm`), Cryptoki PKCS#11 shared library providers, an air-gapped appliance OS, an Obsidian knowledge vault, and Antigravity plugins.

---

## 1. Workspace Layout & Sub-Repositories

This workspace operates as an orchestrated multi-repository project:

```text
ncs-nrf52840dongle-kms/
├── AGENTS.md                         # This file: Project instructions & standards
├── README.md                         # Human-facing workspace overview
├── Makefile                          # Root orchestration (sync, pull, build, flash)
├── .gitignore                        # Global ignore (ignores subrepos and private keys)
├── keys/                             # Cryptographic signing keys (root-ec-p256.pem)
├── scripts/                          # Key generation and helper scripts
├── .agents/                          # Antigravity agent configuration
│   └── plugins.json                  # References companion plugins in ../agentic/
├── hsm-ncs-firmware/                 # Git Repo: Zephyr / NCS firmware workspace
├── hsm-cli/                          # Git Repo: Cross-platform Go CLI (`gphsm`)
├── hsm-pkcs11/                       # Git Repo: PKCS#11 v2.40 shared library provider (`libgphsm`)
├── hsm-obsidian/                     # Git Repo: Obsidian documentation vault
└── hsm-yocto-offgrid-rpi/            # Git Repo: Yocto 6.1 (Blacksail) air-gapped embedded Linux OS
```

---

## 2. Subsystem Summary

### 2.1 Embedded HSM Firmware (`hsm-ncs-firmware`)
- **Framework**: nRF Connect SDK v3.4.1 / Zephyr RTOS with sysbuild.
- **Target Board**: `nrf52840dongle/nrf52840` (`PCA10059`).
- **Secure Boot**:
  - Dual-stage: Stage 1 B0 (immutable bootloader using CC310 hardware crypto) $\rightarrow$ Stage 2 MCUboot (dual slot partition manager) $\rightarrow$ Signed Application.
  - Image signing uses root-level ECDSA P-256 keys (`keys/root-ec-p256.pem`).
- **Dual-Mode Authentication**:
  - Distinct keystore methods (`auth_method_t`): `NONE` (unconfigured), `PIN` (passphrase mode), `SHAMIR` (3-of-5 threshold mode).
  - Extended PIN storage supporting up to 64 bytes with 16-byte random salt and SHA-256 hash.
  - Status query `AT+STATUS?` exposing `CONFIGURED`, `AUTH`, `METHOD`, `RETRIES`, and `KEYCOUNT`.
  - Mutual exclusivity between `AT+AUTH` and `AT+SHARE` enforced with CME errors 41 and 42.
- **USB Interfaces**:
  - `cdc_acm_uart0`: Zephyr kernel console & logger (`LOG_INF`, `LOG_DBG`, `printk`).
  - `cdc_acm_uart1`: HSM binary command/response interaction channel.
- **RGB LED Indicator**:
  - Slowly pulsating / breathing BLUE: Not configured.
  - Solid RED: Configured but locked.
  - Solid GREEN: Authenticated / unlocked.
- **Core Library (`firmware/lib`)**:
  - Decoupled, pure HSM logic implementing the YubiHSM 2 protocol packet framing, command dispatch, session cryptography, and storage abstraction.

### 2.2 Host CLI & Administration Tooling (`hsm-cli`)
- **Executable**: `gphsm` (cross-platform CLI executable).
- **Framework**: Go 1.24+ with Cobra and Charm's Bubble Tea micro-components following Clean Architecture. Hermetic static binary compilation (`CGO_ENABLED=0` on Linux/Windows, `CGO_ENABLED=1` on macOS).
- **Command Structure**:
  - `gphsm device <list|info|init|lock|reset|status|migrate|firmware>`: Physical device lifecycle, administration, and full-device migration.
  - `gphsm key <list|generate|pubkey|sign|migrate>`: Cryptographic key management and single-slot migration.
  - `gphsm unlock` (alias `auth`): Masked PIN prompt (`bubbles/textinput`) with headless stdin fallback, auto-detecting PIN vs Shamir mode.
  - `gphsm device firmware update --file <path>`: Chunked MCUboot streaming with animated progress (`bubbles/progress`) and headless fallback.
  - `gphsm echo`, `gphsm random`.
  - Backward compatibility: Hidden root aliases (`info`, `reset`, `lock`, `init`, `status`, `firmware`, `auth`) and convenience alias `devices -> device list`.
- **Password Quality Policy**:
  - Embedded pure-Go `pam_pwquality` validation enforcing parity with Yocto appliance password complexity.
- **Cross-Platform**: Builds on macOS (arm64), Linux (arm64/amd64), and Windows (arm64/amd64) with zero C dynamic library dependencies.

### 2.3 Documentation & Architecture Knowledge Vault (`hsm-obsidian`)
- Centralized Obsidian markdown vault.
- Follows wikilink conventions (`[[Note Name]]`), YAML frontmatter (`title`, `tags`, `created`), and Mermaid architecture diagrams.
- Stores architecture specs, protocols, session transcripts, and planning roadmaps.

### 2.4 Cryptoki PKCS#11 Provider Library (`hsm-pkcs11` / `libgphsm`)
- **Library**: `libgphsm.dylib` (macOS), `libgphsm.so` (Linux), `libgphsm.dll` (Windows).
- **Standard**: Cryptoki v2.40 specification.
- **Dual-Mode Authentication**: Advertises `CKF_PROTECTED_AUTHENTICATION_PATH` in Shamir mode; adapts `C_Login` to recognize external pre-authentication.
- **Transport**: AT-style ASCII serial protocol communicating with dongle CDC-ACM UART1 interface (`0x1209:0x0001`, protocol `0x01`) or virtual mock PTY (`/tmp/mock-hsm-pty`).
- **Cryptographic Mechanisms**: `CKM_EC_KEY_PAIR_GEN`, `CKM_ECDSA`, `CKM_ECDSA_SHA256` (SECP256R1 / prime256v1).
- **Tooling Compatibility**: Direct compatibility with OpenSC `pkcs11-tool`, OpenSSL 3 `pkcs11-provider`, and OpenSSH.

### 2.5 Air-Gapped Appliance Operating System (`hsm-yocto-offgrid-rpi`)
- **Framework**: Yocto Project 6.1 (`blacksail`) / Linux 6.12+ (`linux-raspberrypi`).
- **Target Hardware**: 64-bit Raspberry Pi (`raspberrypi0-2w-64`, `raspberrypi3-64`, `raspberrypi4-64`, `raspberrypi5`) with Waveshare USB HAT (B).
- **System Identity & Hostname**: Environment-conditioned appliance hostname: `piKMS` in production (`hsm-image-prod`), `piKMS-dev` in development (`hsm-image-dev`), across rootfs image configurations, prompt banners, and network-isolated `/etc/hosts`.
- **Hardening & Isolation**:
  - Full air-gap via kernel network stripping: All IPv4 and IPv6 network protocol stacks (`# CONFIG_INET is not set`, `# CONFIG_IPV6 is not set`) and Netfilter packet filtering (`# CONFIG_NETFILTER is not set`, `# CONFIG_NF_TABLES is not set`) completely eliminated from the Linux kernel. No network protocol families (`PF_INET`, `PF_INET6`) are registered, rendering user-space packet filtering (`nftables`) obsolete and purged from the rootfs.
  - Local IPC retention: Base networking (`CONFIG_NET=y`) and UNIX domain sockets (`CONFIG_UNIX=y`, `AF_UNIX`) strictly preserved for essential local system IPC (`systemd`, `udev`).
  - Secondary bootloader lockdown: U-Boot network subsystems and commands (`CONFIG_NET`, `CONFIG_CMD_DHCP`, `CONFIG_CMD_PING`) completely stripped via `no-net.cfg`.
  - Stealth & clean console: VideoCore boot logos and splash disabled (`CONFIG_LOGO`, `logo.nologo`), systemd startup notifications and watchdog chatter suppressed on HDMI console `tty1` (`10-clean-console.conf`, `20-quiet-console.conf`, `loglevel=0`).
  - Read-only rootfs with dual-slot (A/B) RAUC update daemon and x509 cryptographic verification.
  - Session history deactivation: Production mode (`HSM_DEV_MODE=0`) disables interactive bash command history via `/etc/profile.d/99-hsm-history.sh` (`HISTFILE=/dev/null`, `HISTSIZE=0`, `HISTFILESIZE=0`, `set +o history`) to eliminate forensic key/password leakage; development mode (`HSM_DEV_MODE=1`) retains standard history.
- **Repository Architecture & Encapsulated Layout**:
  - Tidy subrepo layout: External Kas layer repositories cloned to `build/repos/<repo-name>`, package downloads cached in `build/downloads/`, and BitBake shared state cached in `build/sstate-cache/`. Subrepo root remains clean and version-controlled.
- **Custom Driver (`nrf52840-hsm-kmod`)**:
  - Automatically recognizes nRF52840 dongles and creates deterministic `/dev/tty.hsm<ble_address><number>`.
  - Production mode: strictly binds and exposes AT crypto channel (`cdc_acm_uart1`), suppressing debug logging ports.
- **Hardware Real-Time Clock (HW-084 / DS3231)**:
  - Battery-backed Maxim DS3231SN RTC on primary hardware I2C-1 (Pins 1, 3, 5, 9) via Waveshare USB HAT (B) 40-pin passthrough header.
  - In-kernel drivers (`CONFIG_RTC_DRV_DS1307=y`, `CONFIG_RTC_HCTOSYS=y`, `CONFIG_I2C_BCM2835=y`) and firmware overlay (`dtoverlay=i2c-rtc,ds3231`).
  - Kernel-level early boot time synchronization (`CLOCK_REALTIME`) in <50ms without network connectivity.
  - RTC-aware login prompt (`clock-setup.sh`) supporting Enter-to-keep and transactional setuid `hsm-set-date` / `hwclock` synchronization.
- **Dedicated Console User Space**:
  - Native PAM first-login password enforcement (`pam_pwquality`) via shadow expiration (`sp_lstchg=0`) with streamlined first-login wizard (keyboard layout, locale).
  - Management CLI installed as `/usr/local/bin/gphsm` without any legacy `hsmutil` symlink, operating under dedicated unprivileged user `hsmutil`.
  - Auto-mount service granting `gphsm` read/write access to external USB storage partitions.
- **Targeted Authentication Persistence & Volatile Storage**:
  - Read-only rootfs integrity: Root filesystem remains 100% read-only with ephemeral RAM-only tmpfs overlay on `/etc` (`/run/overlay/etc-upper`), preserving RAUC A/B system partition immutability.
  - Label-based filesystem mounting: `/etc/fstab` mounts persistent ext4 storage partitions via volume labels (`LABEL=data` on `/data`, `LABEL=homefs` on `/home`), eliminating hardcoded MMC device indices.
  - Targeted credential persistence: Dedicated directory `/data/etc` (mode `0700`, owner `root:root`) securely stores `shadow`, `passwd`, `group`, and `gshadow` across reboots. On first boot, seeds from rootfs templates; on subsequent boots, restores credentials into the active `/etc` overlay with strict mode and ownership enforcement (`0400 root:shadow`, `0644 root:root`) with corruption fallback.
  - Real-time synchronization: Systemd path unit `hsm-persist-auth.path` and service unit `hsm-persist-auth.service` monitor `/etc/{shadow,passwd,group,gshadow}` for modifications, atomically staging temporary files, rotating `.bak` backups, and executing filesystem `sync` flushes.
  - Shutdown & reboot flush hooks: `ExecStop=/usr/local/bin/hsm-sync-auth.sh` guarantees all pending in-memory credential changes are flushed to MMC storage before filesystem unmounting.
  - Persistent user home: Preserves persistent user home directory when `LABEL=homefs` is mounted on `/home`, bypassing ephemeral tmpfs overlaying on `/home/hsmutil`.

---

## 3. Automation Commands (Root Makefile)

| Target | Description |
| :--- | :--- |
| `make sync` | Syncs/clones missing repositories and plugins, fast-forwards all repos |
| `make status` (or `st`) | Reports git status across root, plugins, and sub-repos |
| `make diff` | Displays uncommitted changes across all repositories |
| `make pull` | Fast-forwards all sub-repositories |
| `make push` | Pushes current branches across all sub-repositories |
| `make worktree-list` (or `wt`) | Lists active worktrees across root and all sub-repositories |
| `make worktree-add` (or `wt-add`) | Creates parallel worktree across root and subrepos (`NAME=<name>`) |
| `make worktree-rm` (or `wt-rm`) | Removes worktree across root and subrepos (`NAME=<name>`) |
| `make worktree-prune` | Prunes stale worktree metadata |
| `make firmware-build` | Builds production and debug firmware |
| `make firmware-flash` | Programs device using J-Link `802007333` |
| `make firmware-monitor`| Connects to firmware console USB port |
| `make cli-build` | Builds `gphsm` for current host |
| `make cli-build-all` | Cross-compiles `gphsm` for all 5 target architectures |
| `make libpkcs11-build` | Builds `libgphsm` PKCS#11 shared provider library via CMake |
| `make libpkcs11-test` | Runs `libgphsm` PKCS#11 unit and interface test suite |
| `make libpkcs11-clean` | Cleans `libgphsm` build artifacts |
| `make integration-test`| Runs end-to-end integration tests using virtual mock PTY |
| `make integration-test-hw`| Runs integration tests against physical connected Dongle |
| `make yocto-build-dev` | Builds development OS image (`hsm-image-dev`) via Kas |
| `make yocto-build-prod`| Builds production air-gapped OS image (`hsm-image-prod`) via Kas |
| `make yocto-bundle`    | Builds signed RAUC A/B update bundle (`.raucb`) |
| `make yocto-shell`     | Launches interactive Kas shell inside build container |
| `make yocto-clean`     | Cleans Yocto temporary build directory (`build/tmp`) |
| `make yocto-distclean` | Distcleans Yocto (purges encapsulated `build/` tree and container volume) |
| `make clean` | Cleans build artifacts |
| `make distclean` | Cascaded distclean across root, firmware, CLI, PKCS#11, and Yocto |
