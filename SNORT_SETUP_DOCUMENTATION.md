# Snort 3 Setup Script Documentation

## Overview

This script automates Snort 3 setup on Kali Linux with:

- Safe error handling and logging
- Automatic backup of modified files
- Interactive and full automation modes
- Guided and expert rule workflows
- Rule syntax validation
- Automatic systemd service creation and startup

Primary script: `setup_snort.sh`

---

## Features

1. Root and dependency checks
2. Interface and HOME_NET detection
3. Snort path discovery (`snort_defaults.lua`, `file_magic.rules`)
4. Auto-generated:
   - `snort.lua`
   - `rules/local.rules`
   - `snort-run` helper command
5. Rule validation before applying
6. Systemd service (`snort3-local.service`) setup and enablement
7. Setup log output to:

`/var/log/snort_setup.log`

---

## Command-Line Options

```text
--auto                   Full non-interactive automation mode
--iface <name>           Interface to monitor (example: eth0)
--home-net <cidr>        HOME_NET value (example: 192.168.1.0/24)
--mode <guided|expert>   Rule mode (default: guided)
--rules-file <path>      File with full Snort rules (expert automation)
--snort-dir <path>       Snort base directory (default: /etc/snort)
--help                   Show help
```

---

## Rule Modes

### Guided Mode

Guided mode asks step-by-step inputs and explains each field before creating a rule.

1. Action (`alert`, `log`, etc.)
2. Protocol (`tcp`, `udp`, `icmp`, `ip`)
3. Source and destination IP/port
4. Message (`msg`), SID (`sid`), revision (`rev`)
5. Optional extra options

Then the script validates and appends the rule.

### Expert Mode

Expert mode accepts full rules and validates:

1. Basic syntax checks (`msg`, `sid`, `rev`, structure)
2. Snort parser test (`snort -T` with temporary rule file)

In automation mode, pass a file via `--rules-file`. Invalid rules stop the process.

---

## Systemd Service

The script creates:

`/etc/systemd/system/snort3-local.service`

Then runs:

1. `systemctl daemon-reload`
2. `systemctl enable snort3-local.service`
3. `systemctl restart snort3-local.service`
4. Active-state check

---

## Common Usage

```bash
sudo bash /etc/snort/setup_snort.sh
sudo bash /etc/snort/setup_snort.sh --auto
sudo bash /etc/snort/setup_snort.sh --auto --iface eth0 --home-net 10.0.0.0/24
sudo bash /etc/snort/setup_snort.sh --auto --mode expert --rules-file /etc/snort/custom.rules --snort-dir /etc/snort
```

---

## Output Files

- `/etc/snort/snort.lua`
- `/etc/snort/rules/local.rules`
- `/usr/local/bin/snort-run`
- `/etc/systemd/system/snort3-local.service`
- `/var/log/snort_setup.log`

---

## Troubleshooting

```bash
bash -n /etc/snort/setup_snort.sh
sudo systemctl status snort3-local.service
sudo journalctl -u snort3-local.service -n 100 --no-pager
sudo snort -c /etc/snort/snort.lua --warn-all
```
