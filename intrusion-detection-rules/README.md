# Suricata rule exercises

- `telnet.rules` alerts on TCP traffic to destination port 23.
- `web.rules` looks for the literal string `lab-marker` in an HTTP request URI sent to port 80.

Validate the rule files against your Suricata installation.

```sh
suricata -T -S telnet.rules
suricata -T -S web.rules
```
