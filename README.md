opera-proxy
===========

Standalone Opera VPN client.

Just run it and it'll start a plain HTTP proxy server forwarding traffic through "Opera VPN" proxies of your choice.
By default the application listens on 0.0.0.0:18080.

## Features

* Cross-platform (Windows7 need patch/Windows 10+/Mac OS/Linux/Android (via shell)/\*BSD)
* Uses TLS for secure communication with upstream proxies
* Zero configuration
* Simple and straightforward

## Installation

#### Binaries

Pre-built binaries are available [here](https://github.com/Alexey71/opera-proxy/releases/latest).

## Launching in Windows 7
On Windows 7, you'll see this error when you launch the program. This means that Go 1.21+ is no longer supported on Windows 7.
You need to patch the opera-proxy binary file, for example with this [link-patch1](https://github.com/stunndard/golangwin7patch) [link-patch2](https://github.com/i486/VxKex) [link-patch3](https://github.com/YuZhouRen86/VxKex-NEXT)
```
opera-proxy.windows-amd64.exe
Exception 0xc0000005 0x8 0x0 0x0
PC=0x0
internal/runtime/syscall/windows.asmstdcall(0x7ff01040013)
internal/runtime/syscall/windows/asm_windows_amd64.s:68 +0x89 fp=0x3df89
0 sp=0x3df870 pc=0x13f072229
rax     0x0
.......
```

#### Build from source

Alternatively, you may install opera-proxy from source. Run the following within the source directory:

```
make install
```

## Usage

List available countries:

```
$ ./opera-proxy -list-countries
country code,country name
EU,Europe
AS,Asia
AM,Americas
```

Run proxy via country of your choice:

```
$ ./opera-proxy -country EU
```

Also it is possible to export proxy addresses and credentials:

```
$ ./opera-proxy -country EU -list-proxies
Proxy login: ABCF206831D0BDC0C8C3AE5283F99EF6726444B3
Proxy password: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJjb3VudHJ5IjoidWEiLCJpYXQiOjE2MTY4MDkxMTIsImlkIjoic2UwMzE2LTYweGY3aTBxMGhoOWQ1MWF0emd0IiwiaXAiOiI3Ny4xMTEuMjQ3LjE3IiwidnBuX2xvZ2luIjoiSzJYdmJ5R0tUb3JLbkpOaDNtUGlGSTJvSytyVTA5bXMraGt2c2UwRWJBcz1Ac2UwMzE2LmJlc3QudnBuIn0.ZhqqzVyKmc3hZG6VVwWfn4nvVIPuZvaEfOLXfTppyvo
Proxy-Authorization: Basic QUJDRjIwNjgzMUQwQkRDMEM4QzNBRTUyODNGOTlFRjY3MjY0NDRCMzpleUpoYkdjaU9pSklVekkxTmlJc0luUjVjQ0k2SWtwWFZDSjkuZXlKamIzVnVkSEo1SWpvaWRXRWlMQ0pwWVhRaU9qRTJNVFk0TURreE1USXNJbWxrSWpvaWMyVXdNekUyTFRZd2VHWTNhVEJ4TUdob09XUTFNV0YwZW1kMElpd2lhWEFpT2lJM055NHhNVEV1TWpRM0xqRTNJaXdpZG5CdVgyeHZaMmx1SWpvaVN6SllkbUo1UjB0VWIzSkxia3BPYUROdFVHbEdTVEp2U3l0eVZUQTViWE1yYUd0MmMyVXdSV0pCY3oxQWMyVXdNekUyTG1KbGMzUXVkbkJ1SW4wLlpocXF6VnlLbWMzaFpHNlZWd1dmbjRudlZJUHVadmFFZk9MWGZUcHB5dm8=

host,ip_address,port
eu0.sec-tunnel.com,77.111.244.26,443
eu1.sec-tunnel.com,77.111.244.67,443
eu2.sec-tunnel.com,77.111.247.51,443
eu3.sec-tunnel.com,77.111.244.22,443
```

You can also skip the SurfEasy discover request and take endpoints from an existing CSV, while still using the normal server selection logic including `-server-selection fastest`:

```
$ ./opera-proxy -discover-csv proxies.csv -server-selection fastest
```

If direct SurfEasy API access is unstable, you can point discovery at a text file with fallback proxies. The app will read `proxies.txt`, test API proxies in parallel, and stop on the first one that successfully completes init/discover. File entries may be plain `host:port`, URL-style `http://user:pass@host:port`, or `host:port:user:pass` like `10proxies.txt`:

```
$ ./opera-proxy -api-proxy-file proxies.txt -country EU
```

By default it tests up to 15 candidates at once. You can change that with `-api-proxy-parallel`:

```
$ ./opera-proxy -api-proxy-file proxies.txt -api-proxy-parallel 15 -country EU
```

You can also download the proxy list from a URL. If the download fails, the app can fall back to a local file:

```
$ ./opera-proxy -api-proxy-list-url https://example.com/proxies.txt -country EU
```
```
$ ./opera-proxy -api-proxy-list-url https://example.com/proxies.txt -api-proxy-file proxies.txt -country EU
```

You can free download proxy servers (default `https://advanced.name/freeproxy`) into a file named `proxies.txt`, use `-fetch-freeproxy-out`. The file name and path can be anything (`D:\myproxy.txt`, `xxxxx.txt`). By default, the `proxies.txt` file is created alongside the `opera-proxy` binary.

```
$ ./opera-proxy -fetch-freeproxy-out proxies.txt
```

You can also run two commands sequentially. The first command will download the proxies and save them to proxies.txt. The second command will launch opera-proxy using the proxies you downloaded. 

```
$ ./opera-proxy -fetch-freeproxy-out proxies.txt
$ ./opera-proxy -api-proxy-file proxies.txt -country EU
```

If you want selected destinations to go directly instead of through the Opera proxy, use `-proxy-bypass`. It accepts a comma-separated list of host or URL patterns and supports `*` in hostnames:

```
$ ./opera-proxy -country EU -proxy-bypass "api2.sec-tunnel.com,*.example.com,https://download.test.local/list.txt"
```

If `-proxy-bypass` is not passed, the app also tries to read `proxy-bypass.txt` from the current working directory. The file supports one pattern per line, comments via `#`, and comma-separated values on the same line.

If SurfEasy discover returns API error `801`, the app also automatically tries `proxies.csv` from the current working directory, even when `-discover-csv` was not passed.

## Client authentication

By default, the local proxy accepts clients without authentication. To require a username and password, pass `-auth-user` and `-auth-password` together:

```
$ ./opera-proxy -bind-address 192.168.1.1:18080 -auth-user alice -auth-password s3cret
$ curl -x http://alice:s3cret@192.168.1.1:18080 https://example.com
```

In HTTP mode, clients must send `Proxy-Authorization: Basic ...`; requests without valid credentials receive `407 Proxy Authentication Required`. In `-socks-mode`, username/password authentication (RFC 1929) is required:

```
$ ./opera-proxy -socks-mode -auth-user alice -auth-password s3cret
$ curl --socks5-hostname alice:s3cret@127.0.0.1:18080 https://example.com
```

When both flags are empty (the default), behavior is unchanged. Supplying only one of them is a configuration error.

By default the listener does not use TLS, so the credentials and plain HTTP proxy requests are sent in cleartext. Use the TLS flags described below, enable authentication only on a trusted network, or place the proxy behind a TLS-terminating tunnel.

Passing the password on the command line exposes it in process listings and shell history. To avoid that, put the credentials in a configuration file readable only by the user running `opera-proxy`:

```
$ chmod 600 opera-proxy.conf
$ cat opera-proxy.conf
auth-user alice
auth-password s3cret
$ ./opera-proxy -config opera-proxy.conf
```

`Proxy-Authorization` is never forwarded to destination servers, regardless of whether client authentication is enabled.

## TLS on the local listener

The local HTTP proxy listener can be wrapped in TLS by passing a PEM certificate (chain) and its private key:

```
$ ./opera-proxy -bind-address 192.168.1.1:18080 -auth-user alice -auth-password s3cret -tls-cert server.crt -tls-key server.key
$ curl --proxy-cacert ca.crt -x https://alice:s3cret@192.168.1.1:18080 https://example.com
```

- TLS is optional and disabled by default; without it, credentials and plain HTTP proxy requests are transferred in cleartext.
- Both `-tls-cert` and `-tls-key` must be set together. TLS 1.2 or newer is required.
- TLS is available in HTTP proxy mode only. `-tls-cert` and `-tls-key` cannot be combined with `-socks-mode`, because TLS-wrapped SOCKS5 is not standardized and is not supported by common clients.
- Clients must support HTTPS proxies and trust the certificate. A self-signed certificate works when clients trust its root/intermediate CA, for example with `curl --proxy-cacert ca.crt`; certificates issued by a private CA or by a public CA for a public hostname can also be used. Public CAs such as Let's Encrypt cannot issue certificates for private IP addresses.
- The server certificate must be valid for the address clients use (DNS name and/or IP SAN). If an intermediate CA is used, include its certificate in the PEM file passed to `-tls-cert`.
- The certificate and key are loaded at startup; restart the proxy after renewing them.

## List of arguments

| Argument | Type | Description |
| -------- | ---- | ----------- |
| -api-address | String | override IP address of api2.sec-tunnel.com |
| -api-client-type | String | client type reported to SurfEasy API (default "se0316") |
| -api-client-version | String | client version reported to SurfEasy API (default "Stable 114.0.5282.21") |
| -api-login | String | SurfEasy API login (default "se0316") |
| -api-password | String | SurfEasy API password (default "SILrMEPBmJuhomxWkfm3JalqHX2Eheg1YhlEZiMh8II") |
| -api-proxy | String | additional proxy server used to access SurfEasy API |
| -api-proxy-file | String | path to text file with candidate proxy servers for SurfEasy API access, one per line; proxies are tried in order until init/discover succeeds |
| -api-proxy-list-url | String | URL of a text file with candidate proxy servers for SurfEasy API access; falls back to `-api-proxy-file` if download fails |
| -api-proxy-parallel | Number | number of API proxy candidates tested in parallel when `-api-proxy-file` is used (default 15) |
| -api-user-agent | String | user agent reported to SurfEasy API (default "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 OPR/114.0.0.0") |
| -auth-password | String | password required from clients (HTTP Basic or SOCKS5 username/password); disabled when empty, must be set together with `-auth-user` |
| -auth-user | String | username required from clients (HTTP Basic or SOCKS5 username/password); disabled when empty, must be set together with `-auth-password` |
| -bind-address | String | proxy listen address (default "0.0.0.0:18080") |
| -bootstrap-dns | String | Comma-separated list of DNS/DoH/DoT resolvers for initial discovery of SurfEasy API address. Supported schemes are: `dns://`, `https://`, `tls://`, `tcp://`. Examples: `https://1.1.1.1/dns-query`, `tls://9.9.9.9:853`  (default `https://1.1.1.3/dns-query,https://8.8.8.8/dns-query,https://dns.google/dns-query,https://security.cloudflare-dns.com/dns-query,https://fidelity.vm-0.com/q,https://wikimedia-dns.org/dns-query,https://dns.adguard-dns.com/dns-query,https://dns.quad9.net/dns-query,https://doh.cleanbrowsing.org/doh/adult-filter/`) |
| -cafile | String | use custom CA certificate bundle file |
| -config | String | read configuration from file with space-separated keys and values |
| -country | String | desired proxy location (default "EU") |
| -discover-csv | String | read proxy endpoints from CSV instead of SurfEasy discover API |
| -dp-export | - | export configuration for dumbproxy |
| -fetch-freeproxy-out | - | download proxy list from `https://advanced.name/freeproxy` and save it as a text file with one ip:port per line. Examples: `-fetch-freeproxy-out proxies.txt` or `-fetch-freeproxy-out D:\myproxy.txt` |
| -fake-SNI | String | domain name to use as SNI in communications with servers |
| -init-retries | Number | number of attempts for initialization steps, zero for unlimited retry |
| -init-retry-interval | Duration | delay between initialization retries (default 5s) |
| -list-countries | - | list available countries and exit |
| -list-proxies | - | output proxy list and exit |
| -override-proxy-address | string | use fixed proxy address instead of server address returned by SurfEasy API |
| -proxy | String | sets base proxy to use for all dial-outs. Format: `<http\|https\|socks5\|socks5h>://[login:password@]host[:port]` Examples: `http://user:password@192.168.1.1:3128`, `socks5://10.0.0.1:1080` |
| -proxy-bypass | String | comma-separated list of destination host or URL patterns that should bypass proxying and connect directly; matching is case-insensitive and supports `*` in hostnames; if omitted, `proxy-bypass.txt` from the current working directory is loaded automatically when present |
| -proxy-blacklist | String | path to file with blacklisted proxy addresses, one `host[:port]` per line |
| -refresh | Duration | login refresh interval (default 4h0m0s) |
| -refresh-retry | Duration | login refresh retry interval (default 5s) |
| -server-selection | Enum | server selection policy (first/random/fastest) (default fastest) |
| -server-selection-dl-limit | Number | restrict amount of downloaded data per connection by fastest server selection |
| -server-selection-test-url | String | URL used for download benchmark by fastest server selection policy (default `https://ajax.googleapis.com/ajax/libs/angularjs/1.8.2/angular.min.js`) |
| -server-selection-timeout | Duration | timeout given for server selection function to produce result (default 30s) |
| -socks-mode | - | listen for SOCKS requests instead of HTTP |
| -tls-cert | String | path to PEM-encoded certificate (chain) for TLS on the local HTTP proxy listener; optional, must be set together with `-tls-key` and cannot be used with `-socks-mode` |
| -tls-key | String | path to PEM-encoded private key for TLS on the local HTTP proxy listener; optional, must be set together with `-tls-cert` and cannot be used with `-socks-mode` |
| -timeout | Duration | timeout for network operations (default 10s) |
| -verbosity | Number | logging verbosity (10 - debug, 20 - info, 30 - warning, 40 - error, 50 - critical, 60 - silent/no output at all) (default 20) |
| -version | - | show program version and exit |

# Proxy Listing Extensions

This document describes the custom proxy-listing features added on top of the original `opera-proxy` behavior.

## What Was Added

The project now supports:

- listing proxy endpoints for one or more countries with repeated discovery and deduplication
- listing proxy endpoints for all countries
- optional proxy speed estimation
- sorting proxy lists by speed, country, or IP
- saving proxy lists directly to a CSV file
- selecting a custom resource for proxy speed checks

## New Flags

| Flag | Type | Description |
| --- | --- | --- |
| `-list-proxies-all` | bool | Lists proxy endpoints for all countries, or for countries selected by `-country` if `-country` was explicitly passed. |
| `-list-proxies-all-out` | string | Saves the proxy list directly to a CSV file. Automatically enables `-list-proxies-all`. |
| `-discover-repeat` | int | Repeats `Discover` requests and merges unique results. Useful when API responses vary between calls. |
| `-estimate-proxy-speed` | bool | Measures proxy response time for proxy-list output. |
| `-proxy-speed-test-url` | string | URL used for proxy speed checks. |
| `-proxy-speed-timeout` | duration | Timeout for one proxy speed check. |
| `-proxy-speed-dl-limit` | int | Download byte limit for one proxy speed check. |
| `-sort-proxies-by` | string | Sort order for proxy lists: `speed`, `country`, `ip`. |

## Updated Behavior Of `-country`

The meaning of `-country` now depends on the mode.

Normal proxy mode:

- `-country EU` means "run proxy through EU"

Listing mode with `-list-proxies`:

- `-country EU -list-proxies` lists proxies for `EU`

Listing mode with `-list-proxies-all` or `-list-proxies-all-out`:

- if `-country` is not passed explicitly, all countries are used
- if `-country EU` is passed explicitly, only `EU` is used
- if `-country EU,AS` is passed explicitly, only `EU` and `AS` are used
- if `-country ALL` is passed explicitly, all countries are used

Important nuance:

- the default value of `-country` is still `EU`, but for `-list-proxies-all` modes that default is ignored unless the user explicitly typed `-country`

## Repeated Discovery And Deduplication

`-discover-repeat` repeats API discovery several times and merges unique `country + ip + port` combinations.

This helps when the upstream API rotates endpoints between requests.

Example:

```
$ ./opera-proxy -list-proxies-all -discover-repeat 5
```

If the API always returns the same endpoints, increasing `-discover-repeat` will not add new rows.

## Proxy Speed Estimation

Speed estimation is based on a real HTTP `GET` request through each discovered proxy endpoint.

It measures practical response time rather than plain ICMP ping.

What is included in the check:

- connection to the proxy endpoint
- proxy tunnel setup
- TLS and HTTP request to the test resource
- reading the response body, optionally limited by `-proxy-speed-dl-limit`

Related flags:

- `-estimate-proxy-speed`
- `-proxy-speed-test-url`
- `-proxy-speed-timeout`
- `-proxy-speed-dl-limit`

Default speed test URL:

- `https://ajax.googleapis.com/ajax/libs/angularjs/1.8.2/angular.min.js`

Important nuances:

- `-list-proxies-all` automatically enables speed estimation
- `-list-proxies-all-out` also automatically enables speed estimation
- failed checks do not stop the whole listing, but the row gets an error in `speed_status`
- if the test resource has a bad or expired TLS certificate, speed checks will fail for all proxies even if the proxies themselves are fine

Example of a TLS-related failure cause:

- the chosen test URL may have an expired certificate, which results in an error like `x509: certificate has expired or is not yet valid`

## Sorting

Proxy list output can now be sorted with:

- `-sort-proxies-by speed`
- `-sort-proxies-by country`
- `-sort-proxies-by ip`

Behavior:

- `speed`: successful speed checks first, fastest rows first, failed checks below
- `country`: grouped by country code and then by address
- `ip`: ordered by IP and port

Examples:

```
$ ./opera-proxy -list-proxies-all -sort-proxies-by speed
```

```
$ ./opera-proxy -list-proxies-all -sort-proxies-by country
```

```
$ ./opera-proxy -country EU -list-proxies -estimate-proxy-speed -sort-proxies-by ip
```

## CSV Output

`-list-proxies-all-out <file>` writes the list directly to a CSV file.

Behavior:

- automatically enables `-list-proxies-all`
- automatically enables speed estimation
- writes only the CSV header and table rows
- does not write service lines like `Proxy login`, `Proxy password`, or `Proxy-Authorization`

Current CSV columns:

- `country_code`
- `country_name`
- `host`
- `ip_address`
- `port`
- `speed_ms` if speed estimation is enabled
- `speed_status` if speed estimation is enabled

Example:

```
$ ./opera-proxy -list-proxies-all-out proxies.csv
```

Filter by countries:

```
$ ./opera-proxy -country EU,AS -list-proxies-all-out proxies.csv
```

Force all countries explicitly:

```
$ ./opera-proxy -country ALL -list-proxies-all-out proxies.csv
```

Use a custom test resource:

```
$ ./opera-proxy -list-proxies-all-out proxies.csv -proxy-speed-test-url https://ajax.googleapis.com/ajax/libs/angularjs/1.8.2/angular.min.js
```

## Output Format Differences

`-list-proxies` to console:

- still prints service lines with credentials before the table

`-list-proxies-all-out` to file:

- writes only CSV table data

This difference is intentional.

## Typical Usage Scenarios

List all countries on screen with speed estimation and repeated discovery:

```
$ ./opera-proxy -list-proxies-all -discover-repeat 5
```

List only Europe and Asia on screen:

```
$ ./opera-proxy -country EU,AS -list-proxies-all -discover-repeat 5
```

Save all countries to CSV sorted by speed:

```
$ ./opera-proxy -list-proxies-all-out proxies.csv -discover-repeat 5 -sort-proxies-by speed
```

Save only Europe to CSV:

```
$ ./opera-proxy -country EU -list-proxies-all-out proxies.csv
```

List one country with manual speed estimation:

```
$ ./opera-proxy -country EU -list-proxies -estimate-proxy-speed
```

Use a different speed-check target:

```
$ ./opera-proxy -list-proxies-all -proxy-speed-test-url https://example.com/file.bin
```

## Known Limitations

- speed estimation depends on the health of the selected test URL
- if the target resource is slow, blocked, or has TLS issues, speed results become unreliable
- `discover-repeat` only helps if upstream responses actually vary
- `host` values in exported tables are generated labels like `eu11.sec-tunnel.com`; they are convenient names for rows, not proof that the API returned exactly that hostname

