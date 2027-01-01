# LAN Discovery and Network Diagnostics CLI

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Language: Python](https://img.shields.io/badge/language-Python%203-blue.svg)](https://www.python.org/)
[![Packet library: Scapy](https://img.shields.io/badge/packet%20library-Scapy-orange.svg)](https://scapy.net/)

A small, interactive Python command-line utility for discovering devices on a local network and performing basic, authorized connectivity checks. It provides two scripts: an interface-aware version (`ağ.py`) and an earlier fixed-subnet version (`ag.py`). The program is intended for learning and controlled network diagnostics; it is not a production-grade scanner.

## Features and Functionality

- Discovers active devices on a local IPv4 network using ARP and attempts reverse-DNS hostname lookups.
- In `ağ.py`, detects active network interfaces and derives a `/24` range from each interface's IPv4 address.
- Offers an optional single-host mode that resolves an IP address or hostname and checks reachability with a TCP SYN probe to port 80.
- Checks TCP ports 1–1024 and labels commonly used ports with likely service names.
- Includes interactive TCP SYN, UDP, and ICMP packet-transmission options for controlled, authorized testing.
- Keeps the workflow in a terminal menu; it does not save scan results or require a remote service.

## Architecture and How It Works

Both scripts are standalone command-line programs. Their flow is: collect a mode and target from the user, discover or resolve the target, display a target list, then run the selected port-check or packet-transmission operation.

- **`ağ.py` (recommended):** Uses Scapy to inspect interfaces and send ARP requests for local discovery. Its optional remote-host mode resolves a hostname to one IPv4 address and probes TCP port 80. TCP port checks use Python's `socket` module with a short connection timeout; service names are labels based on port numbers, not protocol fingerprinting. Scapy is used for the optional packet-transmission choices.
- **`ag.py` (earlier version):** Uses Scapy for discovery, port probing, and packet transmission. Its local discovery range is fixed at `192.168.1.1/24`; it does not detect the machine's active subnet.
- **Data handling:** Results are held in memory and printed to the terminal. The scripts do not provide persistent storage, a web interface, or configuration through environment variables.

The interface-aware script assumes `/24` networks when it derives local ranges, so its discovered ranges may not match networks with other subnet masks. ARP discovery is limited to the local broadcast domain. A remote host's MAC address is not available through this workflow. Firewall rules, routing, operating-system permissions, and network conditions can affect results.

## Tech Stack

- **Language:** Python 3
- **Packet operations:** Scapy (`scapy`)
- **Standard library:** `socket` and `time`
- **Interface:** Interactive terminal prompts

There is no dependency manifest or automated test suite in the repository. Scapy is the only third-party Python package imported by the scripts.

## Installation and Usage

The following example is for a Unix-like system with Python 3 and pip installed. Raw packet operations generally require administrator privileges. Install dependencies in a virtual environment, then run the newer interface-aware script:

```bash
git clone https://github.com/kozmonot20/a-.git
cd a-
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install scapy
sudo .venv/bin/python "ağ.py"
```

Follow the interactive prompts. For a local-only discovery flow, select local network mode and use it only on a network you own or are explicitly authorized to assess. To run the earlier fixed-subnet script instead:

```bash
sudo .venv/bin/python ag.py
```

No `.env` file or environment variables are required. No package lockfile or Scapy version pin is provided. On Windows, Scapy requires its platform-specific packet-capture setup (such as Npcap) and an elevated terminal; the commands above target Unix-like systems.

## Responsible Use and Limitations

Use this utility only on systems and networks that you own or have explicit permission to test. Remote-host probing and packet transmission can cause unwanted traffic or service disruption; do not use them against public or third-party targets without authorization. Run tests in a controlled environment and keep any test traffic minimal.

In particular, `ag.py` uses an extremely short delay between transmitted packets and does not meaningfully rate-limit them. Prefer `ağ.py` for local lab use, and avoid packet-transmission options unless they are necessary and authorized. Neither script is designed for production monitoring, comprehensive discovery, or security assurance.

## Project Structure

```text
a-/
├── .gitattributes  # Git text-file and line-ending handling
├── ag.py           # Earlier CLI with a fixed local subnet
├── ağ.py           # Interface-aware CLI and current recommended entry point
├── LICENSE         # MIT License
└── README.md       # Project documentation
```

## License and Author

Developed by **kozmonot20**. This project is distributed under the MIT License; see [`LICENSE`](LICENSE) for the full license text.
