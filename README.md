# smtp-relay-scanner

A lightweight Bash tool for testing SMTP servers for open relay misconfigurations. Supports plaintext, SMTPS (implicit TLS on port 465), and STARTTLS (explicit TLS on port 587) with automatic detection.

## What it does

Runs 9 non-destructive tests against SMTP servers to check whether they'll relay mail for unauthorized senders. No email is ever sent — the script walks the SMTP handshake up to `RCPT TO`, checks if the server accepts or rejects the recipient, and immediately quits.

**Tests performed:**

| # | Test | Technique |
|---|------|-----------|
| 1 | Direct relay | External sender → external recipient |
| 2 | Source-routed relay | `RCPT TO:<@server:user@external>` |
| 3 | Percent-hack relay | `RCPT TO:<user%external@server>` |
| 4 | Bang-path relay | `RCPT TO:<external!user@server>` |
| 5 | UUCP-style relay | `RCPT TO:<external!user>` |
| 6 | Null sender relay | `MAIL FROM:<>` → external recipient |
| 7 | IP-literal relay | `MAIL FROM:<user@[IP]>` → external |
| 8 | Double-bounce relay | Local sender → external recipient |
| 9 | VRFY/EXPN probe | User enumeration disclosure check |

## Quick start

```bash
chmod +x smtp-relay-scanner.sh

# Plaintext (port 25)
./smtp-relay-scanner.sh mail.example.com

# SMTPS (port 465 — auto-detected)
./smtp-relay-scanner.sh -p 465 mail.example.com

# STARTTLS (port 587 — auto-detected)
./smtp-relay-scanner.sh -p 587 mail.example.com

# Batch scan from file with report
./smtp-relay-scanner.sh -p 465 -f targets.txt -o report.txt
```

## TLS support

TLS mode is auto-detected by port, or set explicitly with `--tls`:

| Port | Auto mode | Transport |
|------|-----------|-----------|
| 25   | `none`    | Plaintext |
| 465  | `smtps`   | Implicit TLS (full session encrypted) |
| 587  | `starttls`| Explicit TLS (upgrade via STARTTLS) |

```bash
# Force STARTTLS on a non-standard port
./smtp-relay-scanner.sh --tls starttls -p 2525 mail.example.com

# Force plaintext even on 465
./smtp-relay-scanner.sh --tls none -p 465 mail.example.com
```

## Options

```
-p, --port PORT         SMTP port (default: 25)
-t, --timeout SECS      Connection timeout (default: 10)
-f, --file FILE         Read targets from file (one per line)
-o, --output FILE       Write results to a report file
--tls MODE              auto | smtps | starttls | none (default: auto)
--from-domain DOMAIN    Sender domain for tests
--to-domain DOMAIN      Recipient domain for tests
-v                      Verbose (-v info, -vv debug)
--no-color              Disable colored output
```

## Dependencies

- `nc` (netcat)
- `timeout` (coreutils)
- `openssl` (required for SMTPS/STARTTLS, optional for plaintext)

```bash
# Debian/Ubuntu
sudo apt-get install netcat-openbsd coreutils openssl

# RHEL/Fedora
sudo dnf install nmap-ncat coreutils openssl
```

## Exit codes

| Code | Meaning |
|------|---------|
| `0`  | No vulnerabilities found |
| `1`  | One or more relay vulnerabilities detected |

Useful for scripting: `./smtp-relay-scanner.sh -p 465 target && echo "Clean" || echo "Vulnerable"`

## Disclaimer

Only use on servers you own or have explicit written authorization to test.

## License

MIT
