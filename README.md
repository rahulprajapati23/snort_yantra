# setup_snort.sh (Snort 3 Automation Tool)

This repository package is only for the `setup_snort.sh` tool.

It is **not** for Trinetra project documentation.

## What this tool does

- Installs/checks Snort 3
- Detects interface and `HOME_NET`
- Generates `snort.lua` and `local.rules`
- Supports custom rule creation (`guided` and `expert` mode)
- Validates rule syntax with Snort parser
- Creates and enables `systemd` service (`snort3-local.service`)
- Creates run helper script `snort-run`

## Requirements

- Kali/Linux with root access
- `snort` package
- `python3`

## Usage

### Interactive

```bash
sudo bash setup_snort.sh
```

### Full automation

```bash
sudo bash setup_snort.sh --auto
```

### Full automation (explicit interface/network)

```bash
sudo bash setup_snort.sh --auto --iface eth0 --home-net 192.168.1.0/24
```

### Expert mode with rules file

```bash
sudo bash setup_snort.sh --auto --mode expert --rules-file /etc/snort/custom.rules --snort-dir /etc/snort
```

## CLI options

```text
--auto
--iface <name>
--home-net <cidr>
--mode <guided|expert>
--rules-file <path>
--snort-dir <path>
--help
```

## Output files

- `/etc/snort/snort.lua`
- `/etc/snort/rules/local.rules`
- `/usr/local/bin/snort-run`
- `/etc/systemd/system/snort3-local.service`
- `/var/log/snort_setup.log`

## Service management

```bash
sudo systemctl status snort3-local.service
sudo systemctl restart snort3-local.service
sudo journalctl -u snort3-local.service -f
```

## Documentation

See `SNORT_SETUP_DOCUMENTATION.md` in this same package.
