# Palisentry: a threat intelligence blocker for Linux

A Linux command-line tool that checks a computer's network connections against a list of known threats, then blocks the dangerous ones if you agree.

It was designed for places where a wrong block is worse than a slow one, such as plants with industrial controllers.

![A dry run: three addresses that it would block, and no changes made](dry-run.png)

## How it stays safe

- **It only looks by default.** Nothing changes unless you add `--apply` and type `APPLY`.
- **It never blocks private addresses**, even if the threat list says to. Your own servers and controllers stay reachable.
- **It only blocks threats marked `High` confidence and `block`.** The rest are logged.
- **Every block can be undone** with `--rollback`. If applying fails halfway, it undoes its own changes.

It also warns when an unexpected computer reaches an industrial port, such as Modbus.

## Try it

This uses example data and changes nothing:

```bash
FW_BACKEND=simulate OT_PEERS="10.50.0.10 10.50.0.20" ./palisentry.sh -i examples/threats.csv -c examples/connections.txt
```

Check your own connections against your own list:

```bash
sudo ./palisentry.sh -i threats.csv
```

Block what it found, then undo it:

```bash
sudo ./palisentry.sh -i threats.csv --apply
```

```bash
sudo ./palisentry.sh --rollback
```

It exits with 0 if nothing matched, 1 if a threat matched, 2 for bad input, 3 for a missing program and 4 if a change was refused or failed.

## Requirements

Bash 4 or later, and `nft` or `iptables` to block.

## Test it

```bash
./test.sh
```

Run as root, this also adds and removes real firewall rules inside an isolated network, so your own firewall is untouched.

## Limits

- It checks connections at one moment, so it can miss short ones. It is not a replacement for continuous monitoring.
- It handles IPv4 only.
- The example addresses come from ranges reserved for documentation.
