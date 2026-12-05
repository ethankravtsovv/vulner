# VULNER

VULNER is an automated network vulnerability scanner written in Bash. It is a
course project for **Cyberium Academy**, program ZX301 (Penetration Testing).

It takes one target, scans it, checks for weak credentials, maps known
vulnerabilities, and lets you browse every result from a menu.

## Authorised use only

This tool launches real scans and credential attacks. Point it only at a
machine or network you own or have written permission to test. Unauthorised
scanning is illegal. It was built and tested against a local Metasploitable 2
lab.

## What it does

The run has five stages:

1. **Input and validation.** You give a target (single IP or CIDR), an output
   directory, and a scan mode (Basic or Full). Every input is validated.
2. **Scanning.** An Nmap TCP scan with service and version detection. A top-20
   UDP scan when run as root.
3. **Weak credentials.** For each SSH, FTP, Telnet or RDP service the scan
   found, it runs Hydra (or Medusa) against a small built-in user and password
   list. Old SSH servers fall back to a legacy `sshpass` sweep.
4. **Vulnerability mapping (Full mode).** Nmap NSE `vuln` scripts, then a
   Searchsploit lookup of each detected service version.
5. **Summary and menu.** A plain-text summary file, then a menu to view each
   result file, grep for a keyword, or zip the whole run.

## Design notes

- **Nothing hangs.** Every scan and credential step runs under a time budget.
  A slow or stuck service is terminated, and the run moves on. Budgets are set
  by environment variables (`TCP_TIMEOUT`, `HYDRA_TIMEOUT`, and others).
- **Clean exit.** A Ctrl-C trap kills every child process, so no scanner is
  left orphaned.
- **Plain output files.** Colour is only sent to a real terminal. The saved
  result files stay plain text.
- **Flags or prompts.** Any value you do not pass as a flag is asked for
  interactively, so flags and prompts mix freely.

## Usage

```sh
./vulner.sh                                      # interactive
sudo ./vulner.sh                                 # interactive, with root
sudo ./vulner.sh -t 192.168.1.0/24 -o run1 -m full   # flag-driven
./vulner.sh --help                               # full option list
```

Run as root for the UDP scan and full NSE coverage.

### Main options

| Flag | Meaning |
| --- | --- |
| `-t, --target <ip\|cidr>` | Target, e.g. `192.168.1.10` or `192.168.1.0/24` |
| `-o, --outdir <name>` | Output directory |
| `-m, --mode <basic\|full>` | Scan depth |
| `-P, --passlist <file>` | Custom password list (else built-in) |
| `-U, --userlist <file>` | Custom user list (else built-in) |
| `--no-udp` / `--no-creds` / `--no-nse` / `--no-searchsploit` | Skip a stage |
| `--skip-telnet` | Drop Telnet from the credential check |
| `-y, --yes` | Non-interactive: use built-in lists, skip the menu |

See `./vulner.sh --help` for the full list.

## Output files

Inside your chosen output directory:

```
tcp_scan.txt   udp_scan.txt   weak_credentials.txt
nse_scan.txt   vulnerabilities.txt   summary.txt
```

## Dependencies

On Kali or Debian:

```sh
sudo apt install -y nmap hydra medusa exploitdb zip sshpass openssh-client
```

## License

MIT. See [LICENSE](LICENSE).
