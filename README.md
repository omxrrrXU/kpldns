# KPLDNS

**A local DNS cache with an optional public DNS-over-HTTPS service.** The local helper runs on your device, keeps short-lived answers in memory, and encrypts DNS requests to an HTTPS resolver. The public service is self-hosted: this repository does not include a live DNS address or hosting account.

DNS caching can make repeat lookups faster. It does not increase internet bandwidth, download speed, or the speed of a website after its address has been found. First lookups still depend on your connection and the upstream resolver.

## Run the local helper

You need Python 3.10 or newer. KPLDNS uses only Python's standard library.

```text
git clone https://github.com/omxrrrXU/kpldns.git
cd kpldns
python kpldns.py
```

It starts on `127.0.0.1:5353`. Keep it running while you use it. For command-line testing:

```sh
dig @127.0.0.1 -p 5353 example.com A
```

## Host a public KPLDNS service

This optional setup lets people anywhere send encrypted DNS queries to your own HTTPS endpoint. You need a Linux server reachable from the internet, a domain name, and Docker Compose v2. The service is open to anyone and has per-IP request limits. It serves DNS over HTTPS on port 443; the raw DNS backend port is not published.

1. Point the domain's public `A` record to the server's public IPv4 address. Add an `AAAA` record only if the server is reachable over IPv6.
2. On the server, clone this repository and enter its folder:

   ```sh
   git clone https://github.com/omxrrrXU/kpldns.git
   cd kpldns
   ```

3. Copy `.env.example` to `.env` and set `KPLDNS_DOMAIN` to your real hostname, such as `dns.example.com`.
4. Allow inbound TCP ports 80 and 443 in the server firewall and hosting firewall, then start the service:

   ```sh
   docker compose up -d --build
   ```

5. The public DoH endpoint is `https://YOUR-HOSTNAME/dns-query`. Caddy obtains and renews the HTTPS certificate automatically when the hostname points to the server and the required ports are reachable.

The endpoint has no shared password because it is meant to be public. The backend limits requests by client IP and caps simultaneous requests. These limits reduce casual abuse but cannot prevent all denial-of-service traffic or hosting charges. Watch your server and adjust the limits in `.env` for real traffic. Do not publish port `8053` or expose the backend container directly.

### Use the public endpoint from Windows, macOS, or Termux

Each user runs the local KPLDNS helper and points it at the public DoH endpoint. Replace the hostname with the one you deployed.

Windows, in an Administrator PowerShell window:

```powershell
py .\kpldns.py --port 53 --doh-url https://dns.example.com/dns-query
```

macOS:

```sh
sudo python3 kpldns.py --port 53 --doh-url https://dns.example.com/dns-query
```

Termux:

```sh
pkg update
pkg install git python dnsutils
git clone https://github.com/omxrrrXU/kpldns.git
cd kpldns
python kpldns.py --port 5353 --doh-url https://dns.example.com/dns-query
```

The Windows and macOS commands need administrator permission to use port 53. Set the device's DNS address to `127.0.0.1` using the steps below. On Termux, test with `dig @127.0.0.1 -p 5353 example.com A`. Android's system-wide Private DNS setting expects DNS-over-TLS, so it cannot use this DoH URL directly; system-wide use needs a VPN-based DNS app or a rooted device.

## Windows local DNS setting

Open a second Administrator PowerShell window, find your active adapter, and point it at the local helper:

```powershell
Get-NetAdapter | Where-Object Status -eq 'Up' | Format-Table Name, InterfaceDescription
Set-DnsClientServerAddress -InterfaceAlias 'Wi-Fi' -ServerAddresses '127.0.0.1'
```

Replace `Wi-Fi` with the adapter name shown on your PC. To restore automatic DNS:

```powershell
Set-DnsClientServerAddress -InterfaceAlias 'Wi-Fi' -ResetServerAddresses
```

Restore DNS before stopping KPLDNS. If the helper is stopped while selected as the system DNS, name lookups fail until you restore another DNS server.

## macOS local DNS setting

In another Terminal window, check the network service name and set it to the local helper:

```sh
networksetup -listallnetworkservices
sudo networksetup -setdnsservers "Wi-Fi" 127.0.0.1
```

Replace `Wi-Fi` if your active service has another name. Restore automatic DNS before stopping KPLDNS:

```sh
sudo networksetup -setdnsservers "Wi-Fi" Empty
```

## Privacy and safety

- The local helper listens only on `127.0.0.1`; other devices cannot use that local listener.
- The optional public service accepts DNS over HTTPS from anyone. It does not expose public UDP or TCP DNS.
- KPLDNS does not log query names or client addresses. The optional public backend keeps eligible answers in memory for up to five minutes, capped by each DNS response's TTL. Caddy access logging is not enabled in the supplied configuration.
- DNS requests from the server go to the configured HTTPS upstream. The default is Cloudflare at `cloudflare-dns.com`; that provider can see the requests it receives.
- The public server's host, network provider, and upstream resolver may still observe network metadata or DNS traffic. This project does not promise anonymity.
- Never use this project as a public service without monitoring it. Rate limits are basic safeguards, not a substitute for a managed resolver's abuse protection.

## Options

Local helper options:

```text
python kpldns.py --port 5353 --cache-size 512
python kpldns.py --doh-url https://dns.example.com/dns-query
```

`--port` selects the local DNS port. `--cache-size` caps cached answers. `--doh-url` sets the encrypted upstream endpoint. KPLDNS supports UDP and TCP DNS on the selected local port.

The public backend supports standard DNS-over-HTTPS POST requests and GET requests with a base64url `dns` parameter. Its `.env` variables control the upstream, cache size, and per-IP rate limit.

## Troubleshooting

- **Port 53 permission error:** start PowerShell or Terminal as an administrator. Use port `5353` for command-line tests that accept a custom DNS port.
- **Address already in use:** stop the other resolver or choose an unused port.
- **Certificate cannot be issued:** confirm the domain points to the server and TCP ports 80 and 443 reach Caddy.
- **Public requests time out:** check the hosting firewall and server firewall. The KPLDNS backend only accepts requests from Caddy inside Docker.
- **Internet lookups stop after closing KPLDNS:** restore the device's previous DNS settings, then stop the helper.

## License

MIT. See [LICENSE](LICENSE).
