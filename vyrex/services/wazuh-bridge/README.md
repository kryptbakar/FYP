# wazuh-bridge

**Built in:** Phase C · **Language:** Python · **Role:** Wazuh Manager API → broker

Asks a **Wazuh manager** over its REST API (port 55000, JWT) what its agents found, and puts the
answers on the VYREX pipeline:

```
Wazuh syscheck (file changes)  -> kind=fim_event
Wazuh SCA (CIS checks)         -> kind=scan_finding
```

Only a real change is sent: a file the manager has listed for the first time is remembered, not
reported. Every machine keeps its own name. Each pull also sends a small sign of life, so that a
silent bridge is noticed (Sensors & Fusion, "By itself").

## What becomes of it

`services/enrichment/wazuh.py` reads the results. A Wazuh check about something VYREX checks too
(an unsafe SSH setting, for example) becomes a second opinion on that same finding, which then shows
two tools (D-035). A check VYREX does not have becomes a line of its own under Compliance. When the
check passes later, the finding closes.

## Run

```bash
make wazuh-pull FIXTURES=1     # samples in fixtures/, no manager needed
make wazuh-pull                # one real pull
docker compose -f docker-compose.yml -f docker-compose.tools.yml --profile hostmon up -d wazuh-bridge   # every 5 minutes
```

## Settings

They are in `.env.example` (WAZUH_API_URL and following). The manager's certificate is checked: give
its CA in `WAZUH_CA_FILE`. `WAZUH_TLS_INSECURE=true` switches the check off, for a closed test network.

## What was tested

`tests/test_bridge.py` runs the bridge against a pretend manager built from Wazuh's published API
description (v4.9). It has not been run against a real manager yet: the image is about 1.5 GB and the
lab machine comes in January 2027.
