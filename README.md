# Boxwarden agent

Security checks for the Linux server you run yourself.
One static binary: it finds what attackers actually use against small VPS setups,
and notices when someone already got in.

```
$ sudo boxwarden scan
[critical] Redis is exposed on port 6379 with no password
  Published by Docker on 0.0.0.0:6379, [::]:6379. Docker writes its own iptables rules, so ufw does NOT block this port.
  fix: In docker-compose.yml publish as "127.0.0.1:6379:6379" instead of "6379:6379", then: docker compose up -d

[critical] Login-capable user added since baseline: sysupd
  uid=0 shell=/bin/sh
  fix: If you didn't make this change, assume compromise: ...
```

## What it checks

| Check | Finds |
|---|---|
| `ssh` | Password and keyboard-interactive login, root login with a password (unless root's password is locked), empty passwords |
| `auth` | A second UID 0 account, accounts with no password, SSH keys planted in service accounts (`www-data`, `redis`, `postgres`...) |
| `files` | `/etc/passwd`, sudoers, cron, systemd units, `PATH` directories and other root-only files writable by users or owned by non-root; readable `/etc/shadow` |
| `updates` | End-of-life OS releases (Ubuntu Pro counts as supported), security updates waiting for a reboot, no automatic updates and nothing patched in two weeks |
| `exposed` | Redis, Postgres, MySQL, MongoDB, Elasticsearch, Docker API, etcd, Kafka, Ollama, ClickHouse, VNC, SMB and others on public addresses, also on non-default ports; admin panels (Portainer, phpMyAdmin, Grafana, Jupyter...); ports published by Docker or Swarm that ufw does not block; Redis, Postgres, Elasticsearch, CouchDB and Memcached answering without a password. Binds to private, Tailscale and docker addresses are not "exposed" |
| `cve` | OS packages on the host and in running containers with published security fixes; anything in [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (exploited in the wild) is critical |
| `ioc` | Signs of compromise: new users, SSH keys, sudo/docker group members, cron jobs, systemd units, SUID binaries and listening ports since your baseline; non-empty `/etc/ld.so.preload`; crypto miners, also renamed ones connected to a mining pool; processes posing as kernel threads; reverse shells; processes running from `/tmp`, `/dev/shm`, memory or a deleted binary; root SUID binaries in temp and home directories |
| `integrity` | `sshd`, `sudo`, `su`, `ps`, `ls`, `ss`, `netstat`, PAM modules and other binaries rootkits replace, checked against the MD5s dpkg recorded at install |
| `docker` | Host-level privileges or access, running containers Docker reports unhealthy, containers in the restarting state, and recognizable Docker Hub `postgres` version tags that indicate a series past or within 90 days of its [final community release](https://www.postgresql.org/support/versioning/). Confirm the running database version before acting on a tag. |
| `tls` | Let's Encrypt certificates (certbot, Caddy) that expired or that renewal has stopped replacing |
| `raid` | Degraded or broken Linux md software RAID arrays, from kernel metadata |
| `backup` | Failed or overdue daily snapshots and overdue weekly restore tests reported by your local backup job |

All checks except `cve` and `integrity` work on any Linux (RHEL, AlmaLinux and Rocky included). `cve` covers Debian and Ubuntu hosts and Debian, Ubuntu and Alpine containers; `integrity` covers Debian and Ubuntu.

### Backup status from your own timer

To opt in, have your existing backup job publish `/etc/boxwarden/backup-status.json` after each run. Boxwarden reads the status file during its normal scan. Your timer owns backup and restore execution and credentials.

```json
{
  "version": 1,
  "repositories": [
    {
      "label": "db-daily",
      "last_success_at": "2026-12-01T03:00:00Z",
      "last_failure_at": "2026-12-02T03:15:00Z",
      "last_restore_test_at": "2026-11-29T04:00:00Z"
    }
  ]
}
```

- Use up to 16 unique labels such as `db-daily`. Each starts with a letter or digit and uses at most 32 ASCII letters, digits, underscores or hyphens. Keep repository URLs, paths, credentials, command lines and Restic output out of the file.
- Store timestamps in RFC 3339, preferably UTC. Keep the latest success and failure across runs. Supply at least one of the two, and omit each timestamp until the corresponding event has happened.
- Set `last_success_at` when a complete new snapshot exists. For Restic, a nonzero backup exit including exit `3` for an incomplete snapshot advances `last_failure_at`. An unchanged run that skips snapshot creation leaves `last_success_at` as-is. See the [Restic backup exit codes](https://restic.readthedocs.io/en/stable/040_backup.html#exit-status-codes).
- An unsuccessful run at or after the last success raises a finding. So does a successful snapshot older than 36 hours. To track restore tests, add `last_restore_test_at` after your operator-run test verifies recovered data in a separate location. Boxwarden flags this date after 8 days.

Use a root-owned status publisher. Serialize writers if several jobs update the same file, and have the hook render the entire document with a JSON encoder before publishing it. Keep the directory root-owned and the file mode `0600`. Write the temporary file in the same directory and then rename it so the scan sees a complete document. For example, a Linux hook can pass its generated JSON on stdin to this function.

```sh
publish_backup_status() (
    set -eu
    umask 077
    status_dir=/etc/boxwarden
    status_tmp=$(mktemp "$status_dir/.backup-status.XXXXXX")
    trap 'rm -f -- "$status_tmp"' EXIT
    trap 'exit 1' HUP INT TERM
    cat > "$status_tmp"
    mv -fT -- "$status_tmp" "$status_dir/backup-status.json"
)
```

A missing or unreadable status file keeps existing backup findings open. To stop monitoring and clear them, publish `{"version":1,"repositories":[]}`. To test a populated file locally, run `sudo boxwarden scan --checks backup`.

## Install

On a fresh Linux server (x86_64 or arm64), have `curl` and standard Linux utilities including
`sha256sum` and `tar`.

1. Sign in to the [Boxwarden dashboard](https://app.boxwarden.sh/) and select **Add server**.
2. Copy the one-line install command and paste it into an interactive `sh` on your server as a
   user with `sudo` access, or from a root shell. Keep the line private. Its enrollment token works
   once and expires after one hour. Select **New token** if it expires.
3. Check that the server appears in the dashboard after its first report. On systemd,
   the installer prints `First scan sent` when the initial scan succeeds. Review
   `/root/boxwarden-baseline.json` for unexpected accounts, keys or services.

The installer connects the server, records a baseline and configures systemd timers. On systems
without systemd, it prints the cron entries to use.

### Update from the dashboard

Open the server in the dashboard and select **Update agent**. Copy the command and paste it into
an interactive `sh` on that server. The update keeps its connection and baseline.

Both dashboard commands check the downloaded script against the SHA-256 checksum in the copied
line before running it. The script reuses a compatible GitHub CLI or downloads a temporary copy
with a pinned SHA-256 checksum. It verifies the release attestation without a GitHub login and
checks the installer and binary before requesting `sudo`.

### Verify and update a release

The manual procedure requires [GitHub CLI](https://cli.github.com/) with `gh attestation verify`
support. To update to a specific version, choose a tag that includes `provenance.sigstore.json` from
[Releases](https://github.com/boxwarden/agent/releases) and replace `vX.Y.Z` below. Run the whole
block in `sh`. It verifies the signed checksum manifest for the selected tag and release workflow,
checks the installer and binary against that manifest, then installs the update. The update keeps
the connection and baseline.

```sh
(
  tag=vX.Y.Z
  case "$(uname -m)" in
    x86_64) binary=boxwarden-linux-amd64 ;;
    aarch64 | arm64) binary=boxwarden-linux-arm64 ;;
    *) echo "Unsupported architecture" >&2; exit 1 ;;
  esac
  tmp=$(mktemp -d) || exit 1
  trap 'rm -rf "$tmp"' EXIT
  cd "$tmp" || exit 1
  base="https://github.com/boxwarden/agent/releases/download/$tag"
  for asset in checksums.txt provenance.sigstore.json install.sh "$binary"; do
    curl -q -fsSL --proto '=https' --proto-redir '=https' -o "$asset" -- "$base/$asset" || exit 1
  done
  gh attestation verify checksums.txt --bundle provenance.sigstore.json \
    --hostname github.com --repo boxwarden/agent \
    --signer-workflow github.com/boxwarden/agent/.github/workflows/release.yml \
    --source-ref "refs/tags/$tag" --deny-self-hosted-runners || exit 1
  for asset in install.sh "$binary"; do
    hash=$(awk -v asset="$asset" '$2 == asset && NF == 2 { print $1 }' checksums.txt) || exit 1
    case "$hash" in *[!0123456789abcdef]*) hash= ;; esac
    [ "${#hash}" -eq 64 ] || { printf 'Missing or invalid checksum for %s\n' "$asset" >&2; exit 1; }
    printf '%s  %s\n' "$hash" "$asset" | sha256sum -c - || exit 1
  done
  sudo env BOXWARDEN_BINARY="$tmp/$binary" sh "$tmp/install.sh"
)
```

For standalone use, replace the final `sudo env …` line in that block with
`sudo install -m 0755 "$binary" /usr/local/bin/boxwarden`. You can also build from source (Go 1.25+):

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o boxwarden ./cmd/boxwarden
scp boxwarden root@your-server:/usr/local/bin/
```

## Use

```sh
sudo boxwarden baseline   # record what "normal" looks like
sudo boxwarden scan       # run all checks
sudo boxwarden scan --json
sudo boxwarden ports      # every listening port: owner, service, risk
sudo boxwarden metrics    # CPU, memory, disks, network, busiest processes, SSH logins of the last 15 minutes
sudo boxwarden scan --checks ssh,exposed   # a subset
sudo boxwarden scan --skip cve            # everything but the slow one
sudo boxwarden scan --push  # send the report to Boxwarden cloud (after `boxwarden enroll`)
```

```
ADDRESS        OWNER                                               SERVICE                        RISK
0.0.0.0:22     sshd (ssh.service)                                  ssh
0.0.0.0:9443   swarm portainer_portainer [portainer/portainer-ce]  https 200 portainer            high: Portainer admin panel
0.0.0.0:55432  docker app-db-1 [postgres:16]                       unknown (no banner, not HTTP)  high: PostgreSQL
```

To identify a port the agent finds the owning process, asks the Docker API which container or Swarm
service publishes it (`GET` only, on an allowlist), and for public ports reads the greeting banner or
makes one `GET /` to the port on localhost. Probe results contain protocol labels, HTTP status codes
and recognized panel labels. It never sends anything that changes state.

Active service identification tries at most 128 public listeners, 16 at a time, with a shared
15-second deadline. Anonymous-access confirmation tries up to 32 risky ports, 8 at a time,
with a separate shared 10-second deadline. The port list labels incomplete identifications.
If either budget is exhausted, the agent marks the exposure check as partial and still reports
findings identified by port or container image, confirmed anonymous access and other checks.

The IOC check reads up to 256 KiB and tracks up to 64 distinct keys per authorized-keys file,
with a limit of 256 key entries per host. If coverage is incomplete, the agent marks IOC as
partial and still sends the findings it collected and results from the other checks.

**Review the baseline output.** If the server is already compromised, the backdoor is now part of
"normal". Any user, key, cron job, unit or port you don't recognize is a red flag.
After you change the server on purpose, run `boxwarden baseline` again.

Exit code is 1 if a check could not run (for example without root), 0 otherwise.

## What it does not do

- **Never changes your server.** Read-only. Fixes are commands for you to run.
- **Opens no ports, accepts no commands.**
- **Keeps your secrets on the server.** The baseline stores names and hashes, not file contents.

With `--push`, Boxwarden receives findings, port inventory and snapshots for the server change
history. Snapshots include local TCP listeners, running Docker containers, local login accounts,
SSH key fingerprints, and safe identifiers for sudo and cron changes. File contents, commands
and key material stay on the host. Sudo and cron file revisions use size and modification time,
so edits that preserve both can be missed. A source the agent cannot observe reliably is omitted
from the snapshot. Metrics also carry recent SSH logins (user, source IP, method, key fingerprint), so
Boxwarden can alert on a login from a new network. The agent accepts no commands from Boxwarden.

Apart from that, only the `cve` check talks to the outside: it sends installed OS package names and versions
to [OSV.dev](https://osv.dev) and downloads the CISA KEV list. Nothing else leaves the machine.
Port identification connects only to the server's own ports on localhost.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Contributions require signing the [CLA](CLA.md).

## License

[AGPL-3.0](LICENSE)
