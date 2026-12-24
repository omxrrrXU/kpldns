# KPLDNS

**A small, local DNS cache with encrypted DNS-over-HTTPS forwarding.** KPLDNS runs on your device, listens only on `127.0.0.1`, and keeps short-lived DNS answers in memory. It has no account, tracking, remote server, or shared access key.

DNS caching can make repeat lookups faster. It does not increase your internet bandwidth, download speed, or the speed of a website after its address has been found. First lookups still depend on your connection and the upstream resolver.

## Quick start

You need Python 3.10 or newer. KPLDNS uses only Python's standard library.

Clone the repository first:

```text
git clone https://github.com/omxrrrXU/kpldns.git
cd kpldns
```

```text
python kpldns.py
```

It starts on `127.0.0.1:5353`. That port works for command-line DNS tools. System-wide DNS settings usually need port 53 and administrator permission; see below. Keep the KPLDNS process running while you use it.

## Windows

Open PowerShell in this folder and start KPLDNS on port 53 from an **Administrator** PowerShell window:

```powershell
py .\kpldns.py --port 53
```

In a second Administrator PowerShell window, find your active adapter and point it at the local resolver:

```powershell
Get-NetAdapter | Where-Object Status -eq 'Up' | Format-Table Name, InterfaceDescription
Set-DnsClientServerAddress -InterfaceAlias 'Wi-Fi' -ServerAddresses '127.0.0.1'
```

Replace `Wi-Fi` with the adapter name shown on your PC. To restore automatic DNS, run:

```powershell
Set-DnsClientServerAddress -InterfaceAlias 'Wi-Fi' -ResetServerAddresses
```

Restore DNS before stopping KPLDNS. If the local resolver is stopped while selected as the system DNS, name lookups will fail until you restore another DNS server.

## macOS

In Terminal, start the resolver on port 53:

```sh
sudo python3 kpldns.py --port 53
```

In another Terminal window, check the network service name and set it to the local resolver:

```sh
networksetup -listallnetworkservices
sudo networksetup -setdnsservers "Wi-Fi" 127.0.0.1
```

Replace `Wi-Fi` if your active service has a different name. Restore automatic DNS before stopping KPLDNS:

```sh
sudo networksetup -setdnsservers "Wi-Fi" Empty
```

## Termux on Android

Install Python and `dig` in Termux:

```sh
pkg update
pkg install git python dnsutils
```

Start KPLDNS on its unprivileged port:

```sh
python kpldns.py --port 5353
```

Open another Termux session and test it:

```sh
dig @127.0.0.1 -p 5353 example.com A
```

This supports lookups from Termux. Android's system-wide **Private DNS** setting requires a public DNS-over-TLS hostname with a valid certificate, so it cannot point directly to this local port. System-wide use on Android needs a VPN-based DNS app or a rooted device.

## Privacy and safety

- KPLDNS binds only to `127.0.0.1`; other devices on your network cannot use it.
- Queries travel from your device to the configured HTTPS resolver. The default is Cloudflare at `cloudflare-dns.com`. That provider can see the DNS requests it receives; read its privacy terms if that matters to you.
- KPLDNS does not store query names in logs. It holds eligible answers in memory for up to five minutes, capped by the DNS response's own TTL.
- No credentials or private connection key are needed or included. Keeping this repository public does not publish your browsing history.
- Do not change `127.0.0.1` to `0.0.0.0` or a network address. Exposing an open resolver to a network can let others use it without your consent.

## Options

```text
python kpldns.py --port 5353 --cache-size 512
python kpldns.py --doh-url https://cloudflare-dns.com/dns-query
```

`--port` selects the local port. `--cache-size` caps the in-memory cache. `--doh-url` changes the encrypted upstream; use a trusted DNS-over-HTTPS endpoint. KPLDNS supports both UDP and TCP DNS on the selected local port.

## Troubleshooting

- **Port 53 permission error:** start PowerShell or Terminal with administrator privileges. Use port `5353` for command-line tests that support custom DNS ports.
- **Address already in use:** another resolver is using that port. Stop it or use another port.
- **No internet or lookup times out:** KPLDNS needs an internet connection to reach its HTTPS upstream. Check connectivity and that the upstream is available.
- **Internet lookups stop after closing KPLDNS:** restore your previous system DNS settings using the commands above, then stop KPLDNS.

## License

MIT. See [LICENSE](LICENSE).
