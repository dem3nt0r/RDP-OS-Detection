# RDP-OS-Detection

A Windows command-line program that probes RDP with Winsock and SChannel to retrieve host and OS information from an NTLM challenge, without sending credentials or completing authentication. It accepts hostnames and IP addresses, uses TCP port 3389 by default, and supports multiple targets from arguments, a comma-separated `-i` value, or a text file.

## How It Works

RDP-OS-Detection requests the CredSSP/NLA path and stops after receiving the NTLM challenge:

```mermaid
sequenceDiagram
    participant C as RDP-OS-Detection (Client)
    participant S as Target (default port 3389)

    C->>S: TCP connect
    C->>S: X.224 Connection Request (TLS + HYBRID/HYBRID_EX)
    S-->>C: X.224 Connection Confirm (selected protocol)
    C->>S: TLS handshake using SChannel
    S-->>C: TLS handshake response
    C->>S: CredSSP TSRequest (NTLMSSP NEGOTIATE, no credentials)
    S-->>C: TLS-protected response containing NTLMSSP CHALLENGE
    Note over C: Parse challenge TargetInfo and version fields
    Note over C: No NTLM AUTHENTICATE message is sent
    C->>S: Close connection
```

The challenge may provide NetBIOS/DNS computer and domain names, an OS version, and a system timestamp. These fields are optional and depend on the server response.

## Usage

### Syntax

```text
RDP-OS-Detection.exe [-p port] [-t timeoutSec] [-w workers] [-i host[,host2,...]] [-f targetsFile] [host ...]
```

### Parameters

| Parameter | Description | Example |
|---|---|---|
| `host` | IP address or hostname; positional targets may be repeated | `10.0.0.5` |

### Options

| Flag | Description | Default |
|---|---|---|
| `-p <port>` | RDP TCP port | `3389` |
| `-t <timeoutSec>` | Socket send/receive timeout in seconds | `5` |
| `-w <workers>` | Concurrent worker threads | `5` |
| `-i <host[,host2,...]>` | Add one host or a comma-separated list; repeatable | None |
| `-f <file>` | Read targets from a file, one per line; blank lines and lines beginning with `#` are skipped | None |
| `-h`, `--help` | Print usage information | — |

### Examples

```text
RDP-OS-Detection.exe 10.0.0.5
RDP-OS-Detection.exe -p 3390 -t 10 -w 4 -i server1,server2
RDP-OS-Detection.exe -f targets.txt
RDP-OS-Detection.exe 10.0.0.5 server2.example.com
```

### Sample Output

```text
10.0.0.5:3389
  Target_Name:           CORP
  NetBIOS_Domain_Name:   CORP
  NetBIOS_Computer_Name: FILESERVER01
  DNS_Domain_Name:       corp.example.com
  DNS_Computer_Name:     fileserver01.corp.example.com
  DNS_Tree_Name:         corp.example.com
  Product_Version:       10.0.20348
  System_Time:           2026-12-02T12:00:00Z

server2.example.com:3389
  ERROR: Target does not support CredSSP/NLA (selectedProtocol=0x00000001)
```

Values are illustrative. The program prints only nonempty fields returned by a successful probe. Failures are printed inline as `ERROR:` messages. Concurrent workers mean target results may appear in a different order from the input.

## Build

Open `RDP-OS-Detection.sln` in Visual Studio and build the `x64` or `x86` configuration. The project uses the Windows SDK, Winsock, and SChannel; the source links `ws2_32.lib` and `secur32.lib` with `#pragma comment` directives.

