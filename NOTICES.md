# Notices

Third-party software, data and services used by the Firewalla Dashboard, with their licences.
The same list is the dashboard's **Credits** page (Settings › Credits and Licences). Written from `app/static/next/credits.json`.

## This Dashboard

Not made, supported or endorsed by Firewalla Inc. It comes as is, with no warranty.

| Name | Version | Licence | What for |
| --- | --- | --- | --- |
| Firewalla Dashboard | -- | Firewalla Dashboard Personal Use Licence | everything on these pages. Written and owned by Stacy Eiben (copyright 2026): free for personal use, may be changed, not to be sold or used to make money without the author's permission (see LICENSE) |

## Software It Runs On

Built on your own NAS from the official images when you press Build; each part keeps its own licence.

| Name | Version | Licence | What for |
| --- | --- | --- | --- |
| [Python](https://www.python.org/) | 3.12 | PSF-2.0 | runs the dashboard |
| [Debian (python:3.12-slim-trixie image)](https://www.debian.org/legal/licenses/) | trixie | Various free licences (mostly GPL / LGPL / BSD) | the operating system inside the container |
| [OpenSSH client](https://www.openssh.com/) | Debian's | BSD-style (OpenSSH) | the read-only tunnel to the router and the one-time setup login |

## The Windows Edition

Only in the Windows installer (the NAS copy doesn't use these); each part keeps its own licence.

| Name | Version | Licence | What for |
| --- | --- | --- | --- |
| [Python (embeddable package)](https://www.python.org/) | 3.12.10 | PSF-2.0 (what it includes, such as OpenSSL and SQLite, is listed in its LICENSE.txt) | runs the dashboard on Windows, its own copy |
| [WinSW](https://github.com/winsw/winsw) | 2.12.0 | MIT | runs the dashboard as a Windows service |
| [Inno Setup](https://jrsoftware.org/isinfo.php) | 6 | Inno Setup License (free, BSD-style) | the installer and the uninstaller |
| OpenSSH Client | Windows' own | Part of Windows (Microsoft's build of OpenSSH) | the read-only tunnel to the router and the one-time setup login |

## Python Packages (the Dashboard)

Exactly the versions in requirements.txt.

| Name | Version | Licence | What for |
| --- | --- | --- | --- |
| [fastapi](https://github.com/fastapi/fastapi) | 0.162.4 | MIT | the web server's framework |
| [uvicorn](https://uvicorn.dev/) | 0.54.0 | BSD-3-Clause | runs the web server |
| [requests](https://requests.readthedocs.io) | 2.34.2 | Apache-2.0 | reads the MSP and downloads the lists |
| [annotated-doc](https://github.com/fastapi/annotated-doc) | 0.0.6 | MIT | used by the packages above |
| [annotated-types](https://github.com/annotated-types/annotated-types) | 0.8.0 | MIT | used by the packages above |
| [anyio](https://github.com/agronholm/anyio) | 4.16.0 | MIT | used by the packages above |
| [certifi](https://github.com/certifi/python-certifi) | 2026.10.23 | MPL-2.0 | used by the packages above |
| [charset-normalizer](https://github.com/jawah/charset_normalizer) | 3.5.2 | MIT | used by the packages above |
| [click](https://click.palletsprojects.com) | 8.5.1 | BSD-3-Clause | used by the packages above |
| [h11](https://github.com/python-hyper/h11) | 0.16.0 | MIT | used by the packages above |
| [httptools](https://github.com/MagicStack/httptools) | 0.9.0 | MIT | used by the packages above |
| [idna](https://github.com/kjd/idna) | 3.20 | BSD-3-Clause | used by the packages above |
| [opentelemetry-api](https://github.com/open-telemetry/opentelemetry-python) | 1.45.2 | Apache-2.0 | used by the packages above |
| [pydantic](https://github.com/pydantic/pydantic) | 2.14.3 | MIT | used by the packages above |
| [pydantic_core](https://github.com/pydantic/pydantic-core) | 2.50.4 | MIT | used by the packages above |
| [python-dotenv](https://github.com/theskumar/python-dotenv) | 1.2.4 | BSD-3-Clause | used by the packages above |
| [PyYAML](https://pyyaml.org/) | 6.0.3 | MIT | used by the packages above |
| [starlette](https://github.com/Kludex/starlette) | 1.10.0 | BSD-3-Clause | used by the packages above |
| [typing-inspection](https://github.com/pydantic/typing-inspection) | 0.4.5 | MIT | used by the packages above |
| [typing_extensions](https://github.com/python/typing_extensions) | 4.16.0 | PSF-2.0 | used by the packages above |
| [urllib3](https://github.com/urllib3/urllib3) | 2.8.0 | MIT | used by the packages above |
| [uvloop](https://github.com/MagicStack/uvloop) | 0.23.0 | MIT OR Apache-2.0 | used by the packages above |
| [watchfiles](https://github.com/samuelcolvin/watchfiles) | 1.3.0 | MIT | used by the packages above |
| [websockets](https://github.com/python-websockets/websockets) | 17.4 | BSD-3-Clause | used by the packages above |

## Python Packages (the Claude Worker)

Exactly the versions in claude-worker/requirements.txt. Only used when you add an Anthropic API key.

| Name | Version | Licence | What for |
| --- | --- | --- | --- |
| [anthropic](https://github.com/anthropics/anthropic-sdk-python) | 2.14.0 | Apache-2.0 | asks Claude, with your API key |
| [annotated-types](https://github.com/annotated-types/annotated-types) | 0.8.0 | MIT | used by the packages above |
| [anyio](https://github.com/agronholm/anyio) | 4.16.0 | MIT | used by the packages above |
| [docstring_parser](https://github.com/rr-/docstring_parser) | 0.18.0 | MIT | used by the packages above |
| [h11](https://github.com/python-hyper/h11) | 0.16.0 | MIT | used by the packages above |
| [httpcore2](https://github.com/pydantic/httpx2) | 2.16.2 | BSD-3-Clause | used by the packages above |
| [httpx2](https://github.com/pydantic/httpx2) | 2.16.2 | BSD-3-Clause | used by the packages above |
| [idna](https://github.com/kjd/idna) | 3.20 | BSD-3-Clause | used by the packages above |
| [jiter](https://github.com/pydantic/jiter) | 0.19.0 | MIT | used by the packages above |
| [opentelemetry-api](https://github.com/open-telemetry/opentelemetry-python) | 1.45.2 | Apache-2.0 | used by the packages above |
| [pydantic](https://github.com/pydantic/pydantic) | 2.14.4 | MIT | used by the packages above |
| [pydantic_core](https://github.com/pydantic/pydantic-core) | 2.50.5 | MIT | used by the packages above |
| [sniffio](https://github.com/python-trio/sniffio) | 1.3.1 | MIT OR Apache-2.0 | used by the packages above |
| [truststore](https://github.com/sethmlarson/truststore) | 0.10.5 | MIT | used by the packages above |
| [typing-inspection](https://github.com/pydantic/typing-inspection) | 0.4.5 | MIT | used by the packages above |
| [typing_extensions](https://github.com/python/typing_extensions) | 4.16.0 | PSF-2.0 | used by the packages above |

## Lists It Downloads

Downloaded by your own dashboard every 30 days and kept on your NAS; not included in this copy. Credit is given here as their licences ask; the two CC BY-NC-SA lists are for non-commercial use only.

| Name | Version | Licence | What for |
| --- | --- | --- | --- |
| [DuckDuckGo Tracker Radar](https://github.com/duckduckgo/tracker-radar) | -- | CC BY-NC-SA 4.0 (Duck Duck Go, Inc.) | which company a site belongs to |
| [Disconnect tracking protection list](https://github.com/disconnectme/disconnect-tracking-protection) | -- | CC BY-NC-SA 4.0 (Disconnect, Inc.) | trackers and ad networks |
| [IPtoASN database (Frank Denis)](https://iptoasn.com/) | -- | Public domain (PDDL 1.0) | which network owns an internet address |

## Lists Second Opinion Downloads

Downloaded by your own dashboard once a day, straight from each source, and kept on your NAS; not included in this copy and never passed on. For your own personal, non-commercial use: some of these sources allow nothing else. Each one can be turned off on the Second Opinion page. A list you add there yourself is yours to check.

| Name | Version | Licence | What for |
| --- | --- | --- | --- |
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) | -- | (c) The Spamhaus Project; free of charge under its DROP terms, with credit given | networks run by criminals or hijacked |
| [Emerging Threats compromised IPs (Proofpoint)](https://rules.emergingthreats.net/) | -- | No licence stated; a free public list | compromised machines |
| [CINS Army list (Sentinel IPS)](https://cinsarmy.com/list-download/) | -- | No licence stated for the list; all rights reserved by Sentinel IPS | addresses seen attacking |
| [blocklist.de](https://www.blocklist.de/en/export.html) | -- | No named licence; free, to be used at your own risk | attackers reported in the last 48 hours |
| [IPsum (Miroslav Stampar)](https://github.com/stamparm/ipsum) | -- | The Unlicense (public domain) | addresses on three or more public lists |
| [Phishing Army](https://phishing.army/) | -- | Free for a person's own protection (a non-commercial community project) | phishing sites |
| [OpenPhish Community Feed](https://openphish.com/) | -- | OpenPhish Terms of Use: personal use only | live phishing pages |

## Services It Contacts

Nothing about your network leaves your NAS except the emails you turn on (to your own address) and, once Claude is set up, the facts about an item Claude is given: when you ask, and in the hourly check, daily digest and nightly review.

| Name | Version | Licence | What for |
| --- | --- | --- | --- |
| Your Firewalla router | -- | Your own device | read only, over its SSH tunnel |
| [Firewalla MSP](https://firewalla.net/) | -- | Your own account and token (optional) | alarms and target lists, read only |
| [Anthropic (Claude)](https://www.anthropic.com/legal) | -- | Anthropic's terms, your own API key | answers when Claude is asked; sends that item's facts |
| Google, Cloudflare, Quad9 | -- | Public services | internet checks only (a web request or a ping, no data) |
| Your email provider | -- | Your own account | the alerts and the daily digest you turn on |

## Names and Pictures

| Name | Version | Licence | What for |
| --- | --- | --- | --- |
| [Firewalla](https://firewalla.com/) | -- | Trademark of Firewalla Inc. | named only to say what this works with; no Firewalla logo is used |
| Show Me How screen pictures | -- | Screens of the Firewalla app and MSP website | show where each step is; names and addresses replaced with stand-ins |
| Equipment drawings | -- | Drawn for this dashboard (same licence as the dashboard) | the Topology and Network Assessment pictures of each model |

The licence texts are at each project's page above (for the Python packages, also inside the installed package).
This list is information, not legal advice.
