# {{ORG_NAME}} egress addresses (reference, added by the server)

Some addresses look foreign, anonymous or unknown in vendor data (a "foreign IP" flag, a proxy or VPN flag, an odd
geolocation) but are {{ORG_NAME}}'s own egress, or a service {{ORG_NAME}} runs. Before you call an IP unexplained or
suspicious, check it against this list. When it matches, name what it is ("203.0.113.40 is the web proxy's egress")
and don't count the address itself as a signal.

<!-- Copy this file to corporate_egress.md (same folder) and replace the examples below with your own ranges. The
     server appends corporate_egress.md, rendered, to the EDR, identity provider, productivity suite, insider risk,
     cloud security, SIEM and device management prompts. Keep entries factual: what the range is and when it shows
     up. Remove this comment. -->

- *Cloud web proxy / secure web gateway:* `198.51.100.0/24`, `203.0.113.0/25`. Managed laptops send web and CLI
  traffic through it, so the identity provider, the productivity suite, the code host, cloud security and insider
  risk often show these as the source, geolocated to the proxy's data centre, often in another state or country.
  Seeing a person switch between their home IP and a proxy address is normal.
- *Automation platform:* `192.0.2.16/30`: workflow runners, the alert bot and their agents.
- *MDM cloud:* the MDM vendor's published egress list (`192.0.2.64`, `192.0.2.65`, ...).
- *Jarvis:* the NAT gateway's static IP (Terraform output `nat_public_ip`): Jarvis's own vendor API calls.
- *Enterprise search connector:* identity provider sign-ins, token grants or SSO events with the connector's crawler
  user agent are the enterprise search product indexing a person's apps, not the person.

What a match does and doesn't tell you:

- It explains the address, nothing more. Proxy and zero-trust egress addresses are often shared with the vendor's
  other customers, so a match doesn't prove the traffic came from a {{ORG_NAME}} device: it fits when the same
  person's other activity (their identity provider sessions, their device's check-ins) fits too. Every other signal
  (an impossible sequence, a new device, a failed MFA, a token used from two places at once) still counts.
- A zero-trust client without dedicated egress addresses leaves from the vendor's shared ranges. Treat such an address
  like a home ISP: fine when it fits the person's pattern, worth a question when it doesn't.
- An address not on this list isn't suspicious for that alone: home ISPs, mobile carriers, hotels and travel are
  normal. Say what you know about it (owner, ASN, whether it fits the person's pattern) rather than "unknown".
- Never put a person's name or email next to one of these addresses in a web search.
