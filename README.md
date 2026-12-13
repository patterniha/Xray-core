# Xray-core, Decoy222 branch

A fork of [patterniha/Xray-core](https://github.com/patterniha/Xray-core) that adds the `Decoy222` dialMode: the filter on the path sees a ClientHello for an allowed name, the server gets the real one. No root.

Upstream PR: https://github.com/patterniha/Xray-core/pull/7

## Usage

Set it on the outbound that dials the server, in `streamSettings.sockopt`:

```json
"sockopt": { "dialMode": "Decoy222.auto.chatgpt.com" }
```

Full form:

```
Decoy222.[strict.][<method>.]<drop>.<name or hex>
```

`<name>` is the decoy server name, one the filter allows.

## Methods

| Method | What the filter sees first | Runs on |
|---|---|---|
| `clienthello` (default) | a small separate ClientHello for `<name>` | Linux, Android |
| `fullhello` | the whole real ClientHello, renamed to `<name>` | Linux, Android |
| `hellostart` | the real ClientHello up to the end of its server name, renamed | Linux, Android |
| `hostname` | the real ClientHello with only the name bytes replaced | Linux, Android |
| `hex` | the bytes you give, in hex | Linux, Android |
| `embed` | a ClientHello for `<name>` carried inside the real one | any OS |

How the first five work: the decoy is sent marked so that it dies before the server, then its bytes are swapped in the kernel for the real ones, and the kernel's own retransmission delivers the real ClientHello.

How `embed` works: the decoy rides in an extra extension at the end of the real ClientHello. The bytes before it are sent with TTL 1 and die at the first hop, so the decoy is the first data on the path; the kernel then resends the rest. The real ClientHello is also cut into two TLS records inside its server name, so no packet holds the whole name. It needs TLS or REALITY with a uTLS fingerprint (the default).

When `clienthello` can't be built for a connection it falls back to `fullhello`, then `hostname`. `hex` has no fallback.

## Drop

How the decoy is stopped before the server.

| Drop | Meaning |
|---|---|
| `auto` | a TTL measured per server and kept in memory for 6 hours |
| `auto-ipopt` | `auto`, or IPv4 options when no TTL can work |
| `1`..`255` | that TTL |
| `ipopt` | IPv4 options (no IPv6) |
| `md5` | a TCP MD5 signature |

With `embed` the value is the TTL of the bytes sent before the decoy: `auto` means 1, or give a number. `ipopt` and `md5` are refused.

## strict

Without `strict`, a connection that can't send the decoy as configured is sent unchanged, with a warning in the log. With `strict` it is closed.

## Examples

```
Decoy222.auto.chatgpt.com
Decoy222.fullhello.17.chatgpt.com
Decoy222.strict.clienthello.auto-ipopt.chatgpt.com
Decoy222.hex.auto.474554202f20485454502f312e310d0a486f73743a20636861746770742e636f6d0d0a0d0a
Decoy222.embed.auto.chatgpt.com
```

`hex` takes 6 or more bytes, shorter than the real ClientHello. When the bytes are a ClientHello, its random, session ID and key shares are new on each connection.

## Rules

- TCP only. UDP and QUIC (h3, Hysteria) are sent as they are.
- Not together with `oob` or `ttl` in the same dialMode.
- Not with `tcpFastOpen` or `tcpMptcp`.
- Not under a finalmask that splits the ClientHello (`fragment`).
- On an outbound with `dialerProxy` it does nothing; set it on the outbound that makes the connection.

## Build

Actions, "Build and Release", Run workflow. It builds Linux (amd64, arm64), Android (arm64), Windows (amd64) and macOS (arm64).
