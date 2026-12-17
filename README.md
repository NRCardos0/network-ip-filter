# network-ip-filter

Group project from the cybersecurity course at ATEC. The script reads a log with one IP address per line, validates each entry with Python's `ipaddress` module and keeps only the external public addresses, so they can be sent to threat intelligence or used in firewall rules.

It drops:

- private RFC 1918 addresses, loopback and multicast
- the DMZ network `198.51.100.0/24` and the management network `10.50.0.0/16`
- anything that is not a valid IP

The external IPs are written, sorted and without duplicates, to `external_threats.txt`.

## How to use

Only the Python standard library is needed.

```bash
python3 network_ip_filter.py
```

The script reads `sample_input.log` from the same folder. To use another log, change the file names at the end of the script.

## Example

With the included `sample_input.log`, the script skips 2 invalid entries (`999.999.999.999` and `invalid_ip_format_999`), filters out 9 internal or private addresses and finds 7 external ones.

`external_threats.txt`:

```
1.1.1.1
185.220.101.5
192.169.10.240
192.169.200.10
192.173.55.100
45.33.32.156
8.8.8.8
```

If the input file does not exist, the script prints an error and exits with code 1.

## Team

Simão Azevedo, Nuno Cardoso, Gonçalo Braga
