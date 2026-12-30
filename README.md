# 🛡️ SYNGUARD
**Intelligent Software-Defined Networking (SDN) Intrusion Detection System**

![Docker](https://img.shields.io/badge/docker-%230db7ed.svg?style=for-the-badge&logo=docker&logoColor=white)
![NodeJS](https://img.shields.io/badge/node.js-6DA55F?style=for-the-badge&logo=node.js&logoColor=white)
![React](https://img.shields.io/badge/react-%2320232a.svg?style=for-the-badge&logo=react&logoColor=%2361DAFB)
![Python](https://img.shields.io/badge/python-3670A0?style=for-the-badge&logo=python&logoColor=ffdd54)
![SQLite](https://img.shields.io/badge/sqlite-%2307405e.svg?style=for-the-badge&logo=sqlite&logoColor=white)

## 📖 About The Project
SYNGUARD is a software-defined networking project for detecting and mitigating L4 DDoS traffic in a Mininet environment. It combines an OS-Ken controller, a Python/XGBoost inference service, a Node.js backend, and a React dashboard for traffic monitoring and incident visualization. 

The backend, inference service, and dashboard use Docker Compose. Mininet and the SDN controller run on the host, so the complete simulation requires a compatible Linux environment.

## ✨ Key Features
* **Detection by rules and a model:** The controller reads the counters of the switches about once per second. Rules find floods, connection attempts and packets that nobody answers. An XGBoost model rates each flow as well, see [what it can and cannot do](#-model-performance).
* **The attacker is blocked, not the victim:** The controller looks at the port, at who has started, and at what comes back. A victim that was blocked by mistake is released.
* **Warnings of slow floods:** Far below the fixed limits for UDP and connection attempts, the dashboard shows a possible flood in yellow. Nothing is blocked because of it, see [known limits](#known-limits).
* **Network policy:** A JSON file says where the switch ports lead. Copied and changing addresses are stopped at these ports.
* **Monitor mode:** Try the detection in a network without blocking anybody.
* **Confirmed blocks:** The dashboard shows whether a rule really drops packets, and how many.
* **No lost incidents:** They are kept on disk until the dashboard has stored them, also after a restart.
* **Live dashboard:** React with WebSocket: current attacks, traffic, topology, incident log and the real state of the detection.
* **Authenticated services:** The controller, the AI service and the backend prove who they are with a key each, and users have to log in.

## 🆕 What Has Improved

Compared with the version of 18 December 2026:

| | Before | Now |
| --- | --- | --- |
| One broken TCP packet | Could stop the controller | Is ignored. Only the headers that are needed are read |
| Who gets blocked | The attacked server could be blocked instead of the attacker | The controller finds out who has started, and releases victims |
| Attacks from `10.0.0.2` | Raised no alert | No address is exempt |
| State on the dashboard | Always "System Online" | The real state, also if the AI service or the controller does not answer |
| AI service | Accepted requests from every program on the computer | Only from the controller, with `CONTROLLER_API_KEY` |
| Published accuracy | 99.6 % | Withdrawn, see [Model Performance](#-model-performance) |

Measured in the isolated lab. "Before" is an earlier state of 23 or 24 December, which was already better than the version of 18 December:

| | Before | Now |
| --- | ---: | ---: |
| New conversations per second, in the benchmark | about 320 | about 2,700 |
| Fast download without an attack | 184 Mbit/s, cut off for 14 s | 2,494 Mbit/s, longest pause 0.01 s |
| 5,000 connection attempts per second: seconds of 9 that arrive | 9.0 | 0.9 |
| Answered questions of a client whose address somebody copies | 6.3 % | 100 % |

The [security review](docs/security/SECURITY_REVIEW.md) has the evidence, and the [roadmap](ROADMAP.md) what comes next. The model file is still the same, and slower floods are still missed, see [Known limits](#known-limits).

## 🏗️ System Architecture

```mermaid
flowchart TB
    A[Mininet Network Emulation] -->|OpenFlow traffic and statistics| B[OS-Ken SDN Controller]
    B -->|Extracted flow features| C[Python / XGBoost Inference API]
    C -->|Decisions| B
    B -->|Blocks, confirmed by the switches| A
    B -->|Measurements and incidents, passed on by the API| D[Node.js Backend]
    D -->|Persist and query incidents| E[(SQLite Database)]
    D -->|WebSocket and REST updates| F[React Dashboard]
```

1. **Network Layer:** Mininet generates realistic benign and malicious traffic.
2. **Control Layer:** OS-Ken SDN Controller captures flow statistics and routes them to the AI engine.
3. **AI Layer:** The Python API classifies extracted flow features using the XGBoost model.
4. **Backend & Database:** Node.js logs the incidents into a persistent SQLite volume and broadcasts WebSocket alerts. The controller writes each incident to its own disk first and sends it again until it is stored, also after a restart (see [When something fails](#when-something-fails)).
5. **Presentation Layer:** The React dashboard visualizes the data for the on-duty admin.

## 📊 Model Performance

Until December 2026, this place showed an accuracy of 99.6 % and a ROC-AUC of 1.000. That table and its chart are withdrawn: 795 of the 935 records that they were measured on had been used for the training. The numbers below come from [the analysis of stage 3A](docs/research/stage-3a/01_MEVCUT_MODEL_ANALIZI.md) (in Turkish), which can be repeated with [its scripts](docs/research/stage-3a/analysis/README.md).

### What is proven

These statements follow from the model file, the data set and the code. They do not depend on a choice of test records.

* **What it was trained with:** 4,986 of the 6,233 usable records, exactly the 80 % that the notebook selects. All 3,220 nodes of the saved trees fit to these records, and to none of the other splits that were tried.
* **What it does in the running system:** with the values that the controller measures, the model decides like one rule: an attack has packets below 128 bytes on average and more than about 16,529 packets per second. All 195 cases that the trees can tell apart were checked. The controller could do the same without a model.
* **Where the attacks come from:** all of them are from one sender to one target in one recording of six minutes. Of the 711 attack records that were kept apart, 92.8 % have the same four values as a record of the training.

### Measured again

| Records | Number | Accuracy | Precision | Recall | F1-score |
| --- | ---: | ---: | ---: | ---: | ---: |
| Kept apart from the training | 1,247 | 99.44 % | 99.03 % | 100 % | 99.51 % |
| Of these, only those with values that the training did not contain | 569 | 99.12 % | 91.07 % | 100 % | 95.33 % |
| Withdrawn: 85 % of them were used for the training | 935 | 99.57 % | 99.24 % | 100 % | 99.62 % |

All three rows are about the same recording. They use the values of the data set, which mean something else than the values of the same name that the controller measures. **So none of them says how many attacks are recognised in a real network, or how many honest users are blocked.** If the answers in the recording had come 0.1 ms later, the model would have recognised 26 % of the same attacks instead of 100 %.

### What is not known yet

How well another attack, another network or another tool is recognised has not been measured with independent data. Stage 3 of the [roadmap](ROADMAP.md) creates a data set for this, from the values that the controller really measures. Sessions are kept together, so that no part of a recording can be in the training and in the test. Until a model does better than simple rules there, the present one stays as a reference only. The protection of the network does not depend on it. [Known limits](#known-limits) shows what the rules do and what they cannot do.

## 🧱 Protection of the Network

### Network policy

A switch sees only what a sender writes into its packets, and an attacker can write anything. What it cannot change is the switch port that its cable is plugged into. So tell the controller where the ports lead, in a JSON file:

```bash
NETWORK_POLICY=policies/start-topology.json python3 sdn_controller.py   # start.sh does this
```

| Port type | Meaning | What the controller does there |
| --- | --- | --- |
| `host` | One device | Only the first network card may use the port, until the cable is unplugged or the card is silent for a minute. Another port can use its address only after ten minutes of silence. After three floods within a minute, the whole port is limited to 1,000 packets per second. |
| `shared` | Several devices behind a switch without OpenFlow, an access point or virtual machines | Each network card is judged alone. After three floods, the card is limited, or the way to the attacked target if several cards take part. A device can change from one shared port to another within three seconds. |
| `router` | Other networks, or users who share one address (NAT) | Any number of IP addresses. Each one is judged alone. If a flood only opens connections, only new connections to the target are blocked, and the existing ones of all others behind the address go on. If nobody can be named, because each packet has another address, new connections to the target are limited to 1,000 per second for everybody behind the port. After three floods, the way to the attacked target is limited. |
| `switch` | Another switch of this controller | Nothing. The packets have been checked where they entered. |
| `unknown` | Not described | The controller guesses, see the limits below. |

If others use a port as well, a limit does not affect the up to 100 fastest connections that were there more than ten seconds before and that are not a part of the flood.

**Who has started it?** An attacked host answers, and its answers can be more than the attack. The controller asks where the packets enter, who has sent the first one, and whether somebody else uses the same address. Only a sender that was the first and gets nothing back, or that opens connections, is certainly the attacker, and only then its whole port can be limited. Otherwise it only blocks or limits the packets between these two hosts. A moment later the truth is visible: whoever only answers falls silent when the other side is stopped. Its block is removed, and the incident becomes a "Reply to a Flood".

Switches count connection attempts and refusals for a whole port. Before somebody is blamed for them, the switch gets a counter for this conversation alone, so this takes a second longer.

A port can also have details: `{"type": "host", "macs": ["00:00:00:00:00:02"]}` ties it to a network card. Do this for servers, because without it the first one to use an address keeps it. `"cards"` allows more cards at a host port, `"new_conversations"` (within 10 seconds) and `"new_connections"` (per second) raise two limits. `"device": "name"` says that several host ports belong to one device with several network cards (teaming). `"other_ports"` is the type of all ports that are not listed, and `"max_rules_per_switch"` limits the forwarding rules (default 10,000). `"services"` lists servers that may be faster than usual, for example a DNS server with 40,000 packets per second. This limit is for everything that one sender (a port, or a network card at a shared port) sends to the service, whatever addresses it uses, and only for clients that use their own address. [`policies/example-router.json`](policies/example-router.json) shows all of this. A mistake in the file stops the start.

### Protocols

| Protocol | With `MITIGATION=block` (default) | With `MITIGATION=monitor` |
| --- | --- | --- |
| IPv4 | Examined. One rule per conversation | Examined, never dropped |
| ARP | Checked for forged addresses, at most 500 per port within 10 seconds, together with other packets without a rule | Forwarded by the switch |
| IPv6 | `IPV6=forward` (default): forwarded by the switch, **not examined**. Only if one port sends more than 50,000 small packets per second, its IPv6 is limited to that number. `IPV6=limit`: at most 10,000 packets per second from each port. `IPV6=drop`: dropped | Always forwarded, whatever the setting is |
| Others, such as MPLS or PPPoE | Forwarded by the controller, at most 500 packets per port within 10 seconds | Forwarded by the switch |
| VLAN tags | One tag is read, but VLANs are not kept apart: a host can reach other VLANs through this network. Packets with two tags count as "others" | Forwarded by the switch |

If your servers have IPv6 addresses, an attacker can use IPv6 to get around the detection. Choose `limit` or `drop`, or do not give them such addresses.

### Known limits

* **Slow floods.** The model recognises floods of small packets (below 128 bytes on average) from about 16,500 packets per second. At ports of the policy, more is found: small packets of one sender to one target are added up, TCP connection attempts from 2,000 per second if they are most of what a port sends (otherwise from 5,000, or 20,000 from a router), and large packets that nobody answers from 5,000 (TCP) or 20,000 (all others) per second. Slower floods are missed. So are floods of requests that a server really answers, for example web pages. In a pilot with 20 recorded attacks, most of them below these limits, the rules found seven, one of them only because of a wrong counter. This needs better rules or a better model.
* **Slow floods are only reported.** At ports of the policy, the controller warns of two kinds. The incident log shows them as `WARNING`, and nothing is blocked.
  * **UDP:** a target suddenly gets at least 1,000 small packets per second more than usual and does not answer them, or it refuses the packets of a sender that goes on with at least 500 per second. Behind a `router` port, a flood can use a new address for each packet. Then the port sends at least 1,000 small packets per second more than usual that belong to no known conversation, and hardly anything comes back for them. Only the port is named, nobody else. For this, the switch counts the UDP packets that a router port sends and those that go to its network cards, with a few more rules at router ports only. A port with more than four network cards is not judged. Such a flood is missed if it uses its addresses more than once and begins fewer than 1,000 conversations per second, if most answers to its port leave through another router or network card, or if enough other clients of the same router are answered: in a simulation, 200 answered clients per second hid a flood of 1,500. In BOUN, a public recording, monitor mode found all four floods of 1,700 to 4,100 packets per second within three seconds, at a router port of their own and at the port of the whole campus. Block mode also found all of them at a port of their own. At the port of the campus, it found the two slowest nearly always, but the two fastest only rarely: the controller then passes on so few packets that the answers to honest clients hide the flood. It still reports that the port begins too many conversations.
  * **Connection attempts (SYN):** a port opens at least 100 connections per second that do not end. They also have to be empty, or refused by the computer that has opened them, or more than 1,000 per second, or hidden: the port sends hardly anything else, and the attempts have content or always come from new addresses, as some tools do. In the last case only the port is named, nobody else. The switch counts the ends (FIN) and the TCP packets without SYN, RST and FIN for this, with two more rules at each entry port. An attacker who shares the port with others, or who mixes the attempts with other packets, can still be missed below 1,000 per second.

  In the recordings of the pilot, the warnings found all five SYN floods and five of the six UDP floods that were missed before, after 1.6 to 4.5 seconds, and nothing in 80 minutes of honest traffic. But the limits were chosen after these attacks had been seen, so new recordings have to confirm them. Sensors that send many small packets without an answer cause a warning: list them in `"services"`. Packets of such a service are not counted at all, so whoever forges the addresses of its clients is not noticed by this warning. If a server fails, its clients can cause one as well, and so can somebody who tries many addresses where nobody answers. Behind a router port, so can more than 1,000 new clients per second whose server takes two seconds or longer to answer, or sends back fewer than half as many packets as it gets. While the table of rules is full, all clients count as new.
* **Busy services.** A client that exchanges more than about 16,500 small packets per second with one server, for example with a cache, looks like a flood. Several clients together may send 50,000 to one server. Without TCP, one sender may also send at most 50,000 larger packets per second to one target, answered or not. List such services in the policy. Confirmed TCP transfers may be as fast as the line allows: 5.6 Gbit/s with packets of 1,500 bytes were not blocked in the lab.
* **Hiding behind a download.** Whoever really downloads something can send small packets within the same connection that look like confirmations, up to one for each 1,000 bytes that it gets. The server drops them, but they arrive.
* **Two routers, or two network cards.** If one device answers with another network card than the one that receives, name it in the policy (`"device"`). Without that, transfers above 50,000 packets per second are blocked. If the confirmations of an upload come back through a router at another switch, that switch does not see the upload. More than about 16,500 confirmations per second (some 400 Mbit/s) then look like a flood.
* **Two users with one private address.** If somebody at another port or behind another router uses the address of a client and sends packets that the server refuses, the controller cannot tell whose fault that is. So it does not stop them, as long as they are too few to be a flood of their own (10,000 per second in the tests). The client keeps its connection.
* **Ports that nobody has described.** Without a policy, a flood that changes its MAC address or its target several times per second gets through almost completely, and somebody who copies the MAC and IP address of a host can interrupt it for about two seconds. Honest hosts beside the attacker kept their connection in the tests. These risks (SG-H1, SG-H3 and SG-M1 in the [roadmap](ROADMAP.md#risk-register)) are closed only at ports with a type.
* **Who was first.** A host port without `macs` belongs to the first network card that is seen there. If an attacker uses the address of a server before the server has sent anything, the server is refused at its own port, and the dashboard shows it. The first network card that uses an IP address also counts as its owner. This is never used against somebody whom the target answers.
* **The first seconds.** The switches are measured about once per second. So the first one or two seconds of every new flood arrive. It takes up to five if a victim has contacted the attacker first or two attackers work together, or if refusals have to be counted, and up to six if somebody behind a router changes its address every second. If the computer of the controller is busy, it measures the switches less often. Then a flood is found after two or more of these measurements, which can take 15 seconds and more, and the dashboard says so.
* **Pulses.** Somebody who floods for less than a second, waits some seconds and starts again is blocked for a minute each time that it is found. Over ten minutes, 0 to 5 % of pulses of half a second every 2 seconds arrived in the tests, 10 to 30 % of pulses of 0.9 seconds every 5 seconds, and half or more of them if there is only one every 20 seconds.
* **Very short floods.** If the victim has sent the first packet and the flood ends within about three seconds, the archive can name the victim as the attacker. Only the way between these two hosts is blocked then.
* **Broadcasts and new conversations.** They have no rule on the switch, so each of these packets goes to the controller. A switch passes on at most 1,000 per second from each port. From the port where they enter the network, the controller accepts 500 broadcasts or packets to unknown targets and 300 new conversations within 10 seconds (3,000 from a router), and reports more as "Controller Overload". ARP between hosts that know each other has a limit of its own, 300 per second, so that nobody becomes unreachable behind such a flood. The limits on the switch need OpenFlow meters, which Open vSwitch supports.
* **A busy controller.** In the lab it handled about 2,700 new conversations per second with simulated switches, and 860 of 900 per second with Open vSwitch, which passes on at most 1,000 packets per second from each port ([measurements](docs/security/performance/README.md)). If packets have to wait, each port gets 50 per second until nobody waits any more, and the dashboard names the port. Others behind the same port then also need several attempts for a new connection. Running connections go on.
* **Many conversations.** If a switch has more rules than allowed, or one port uses half of them, new conversations between two network cards share one rule. Nobody loses the connection, but they are only measured together. Small packets below 50,000 per second and large ones that somebody answers are then not judged one by one.
* **Many senders together.** One target gets at most 50,000 small packets per second, and 50,000 large ones that nobody answers, from all senders below their own limits. Above that, the strongest ports are stopped first, and among them the one whose rate has grown the most. An honest client that sends about as much as each of the attackers can be hit. Two hosts that work together can use this up: one confirms the packets of the other. If the target is behind a router port and the helper behind another one, this is possible for each pair of attackers, because all routers count as one place.
* **Servers that send to the Internet.** One host may send at most 50,000 packets per second that nobody answers or has asked for to all addresses behind a router. Above that, its way to this router is limited. List a video or backup server in `"services"`. The same is true for a recorder to which several cameras send more than 50,000 packets per second that it does not answer. Television for everybody (multicast) may send 20,000 packets per second from one server. Above that, only its packets to groups are limited.
* **Loops and VLANs.** The network must not contain loops, because broadcasts would circle in them. `custom_topo.py` has one. VLANs are not kept apart.
* **Switches.** They need OpenFlow 1.3 with four tables. Meters, TCP flags and the action NORMAL are used if they exist. Without meters, a port that would be limited is closed for a minute. The dashboard lists what a switch does not support. Only Open vSwitch was tested.

### Monitor mode

Try the detection in a new network without letting it interrupt anyone: start the controller with `MITIGATION=monitor`. Every switch then forwards all packets itself, like a switch without a controller, and only sends copies of the first ones. No rule drops or limits anything, and if the controller stops, the network goes on. Only the copies are limited, to 500 per second from each switch, so that a flood cannot keep the controller busy for minutes. In the lab, a flood of 342,992 packets arrived as completely as with switches that have no controller at all. The dashboard marks every incident as "Monitor only, not blocked".

### Recording a data set

The controller can record what the switches count, and calculate features from it. This is off by default, changes no decision, and works in a program of its own. If that program is too slow or stops, copies are dropped and the detection goes on.

```bash
TELEMETRY=record,features TELEMETRY_FOLDER=/data/telemetry python3 sdn_controller.py
```

`counters` as a third part asks the switches for the counters of their ports and for accepted TCP connections. Recordings contain the addresses of the network, so keep them as safe as the incidents. [datalab/README.md](datalab/README.md) shows how whole sessions with labels are recorded in a closed lab.

### When something fails

| What fails | What happens |
| --- | --- |
| Dashboard backend | Attacks are still blocked. Incidents wait in `controller_data/events.db` next to the controller (another place: `EVENT_STORE`), and are sent again after 1, 2, 4 ... 30 seconds. They survive a restart and a crash of the controller. Each has an ID, so none is stored twice. |
| Too many waiting incidents | The file keeps at most 10,000 incidents and 64 MB. Then the oldest are given up, first those that are no attacks. The dashboard shows how many are waiting and lost. |
| Full or broken disk of the controller | Up to 1,000 incidents wait in the memory. A damaged file is kept under another name. The dashboard shows it. |
| AI service | Fixed rules still work: connection attempts, unanswered packets, more than 16,500 small or 50,000 other packets per second. The dashboard says so. |
| Controller | Existing conversations go on, and blocks end after 60 seconds. New conversations fail until it is back. In monitor mode nothing changes. |
| Database locked by another program | Incidents wait in the controller. Entries of the audit log wait in the memory of the backend and keep their time. |

The archive keeps 100,000 incidents and 100,000 audit entries (`INCIDENT_LIMIT` and `AUDIT_LIMIT` of the backend). An archive that is already larger is not cut at an upgrade, it only stops growing. `GET /api/health` of the backend and `GET /health` of the AI service are for monitoring tools and need no login. **System Health** in the dashboard shows the state of the controller.

## 📸 Screenshots

### 🔐 Login Screen
<img width="1846" height="792" alt="admin login" src="https://github.com/user-attachments/assets/4f98d631-571e-4e3a-ab58-9c3e9b0d8a73" />
<img width="1848" height="785" alt="user login" src="https://github.com/user-attachments/assets/346c82ca-49ef-4474-86e4-6b5b1318a2e3" />

### 🚨 Live Traffic & Incident Logs
<img width="1850" height="883" alt="LiveTraffic" src="https://github.com/user-attachments/assets/489ccd03-99e7-4e31-ba9c-6696ee113b7d" />
<img width="1845" height="793" alt="Incident Logs" src="https://github.com/user-attachments/assets/465086bb-945a-4f59-b6c1-be430a2c189a" />

### 🕸️ SDN Topology Map
<img width="1849" height="878" alt="Topology Map" src="https://github.com/user-attachments/assets/1fcbcf0e-4840-4a00-9cbf-cbca87200507" />

### 💻 OS-Ken SDN Controller Terminal
<img width="1849" height="790" alt="osken terminal" src="https://github.com/user-attachments/assets/5cf05f31-49ac-412d-9d28-4976c5cb5c3e" />

### 👥 User Management
<img width="1849" height="786" alt="user management" src="https://github.com/user-attachments/assets/93882474-b0d3-41b0-b8cf-503f1ee28a47" />

## 🚀 Quick Start

### Prerequisites
* Docker & Docker Compose
* Git
* A Linux host or Linux VM with Mininet and Open vSwitch
* OS-Ken and the host-side Python dependencies required by the controller
* A graphical terminal environment if using the multi-terminal launch script

### Installation
**1. Clone the repository**

```bash
git clone https://github.com/umtoztrk/SynGuard-SDN.git
cd SynGuard-SDN
```
**2. Configure the secrets**

```bash
umask 077
cp .env.example .env
```

On a new installation fill in the five empty values in `.env`: three keys, and the name and password of the first admin. The keys are random values that you create yourself. They cost nothing and do not come from another service:

```bash
for name in JWT_SECRET SERVICE_API_KEY CONTROLLER_API_KEY; do echo "$name=$(openssl rand -hex 48)"; done
```

Each key protects another connection, so that no program can pretend to be a part of SynGuard:

| Key | Who proves what | Without this check |
| --- | --- | --- |
| `JWT_SECRET` | The backend signs the logins of the users | Anybody could make a login of an admin |
| `SERVICE_API_KEY` | The AI service proves to the backend that a report is real | Anybody could write false incidents into the dashboard |
| `CONTROLLER_API_KEY` | The controller proves to the AI service who it is | Any program on the computer could send false incidents through the AI service |

**Upgrading?** `CONTROLLER_API_KEY` is new since December 2026, and nothing starts without it. Keep your `.env`, add the key once, and restart the services and the controller:

```bash
printf '\nCONTROLLER_API_KEY=%s\n' "$(openssl rand -hex 48)" >> .env
docker compose up -d --build
```

All settings:


| Variable | Required | Purpose |
| --- | --- | --- |
| `JWT_SECRET` | Yes | Signs the login tokens. At least 32 characters. Changing it logs everyone out. |
| `SERVICE_API_KEY` | Yes | Lets the AI service send results to the backend. At least 32 characters, different from `JWT_SECRET`. |
| `CONTROLLER_API_KEY` | Yes | Lets the SDN controller use the AI service. Different from the other two, without quotes, 32–128 letters, digits, underscores or hyphens. |
| `ADMIN_USERNAME` | First start | Name of the first admin. Ignored once the database has users. |
| `ADMIN_PASSWORD` | First start | Password of the first admin. At least 12 characters. |
| `CORS_ORIGIN` | No | Addresses the dashboard is opened from, separated by commas, without a trailing slash. Default `http://localhost:5173,http://127.0.0.1:5173`. |
| `VITE_API_URL` | No | Backend address used by the browser. Default `http://localhost:3001`. Rebuild after changing it. |
| `BIND_ADDRESS` | No | Network address of the dashboard and backend ports. Default `127.0.0.1` (this computer only). |
| `TRUST_PROXY` | No | Number of reverse proxies in front of the backend. Default `0`. |

Never commit `.env`. Remove the bootstrap admin credentials from the file after provisioning and recreate the backend container. The host controller checks for duplicate keys in the adjacent `.env` and uses only its own key. An exported `CONTROLLER_API_KEY` takes precedence. Do not source the file into a shell.

**Upgrading an existing database?** Accounts from before login enforcement and admins still using the published default are locked. Verify ownership before [recovering a locked account locally](docs/security/SECURITY_REVIEW.md#upgrading-an-existing-installation).

**3. Start the Dockerized Services (Backend, AI, UI, Database)**

```bash
docker compose up -d --build
```
**4. Launch the SDN & Network Simulation**

The controller runs on the host and needs its Python packages:
```bash
pip install -r requirements.txt -c constraints.txt
```

Open a new terminal on your host machine and run the initialization script. This will clean up previous artifacts and automatically spawn separate terminal windows for the SDN Controller and Mininet Topology:
```bash
./start.sh
```
The script also starts Open vSwitch with one pool of memory (`MALLOC_ARENA_MAX=1`) instead of eight per processor. Otherwise a flood from
random network cards can fill its memory (2.8 GB in 15 minutes, see [the measurements](docs/security/SECURITY_REVIEW.md#stage-3b-telemetry)).
No rule of the defense changes. Open vSwitch has to be restarted for this, so the script only does it if there is no bridge. If there are
bridges that are not from Mininet, it neither restarts Open vSwitch nor cleans up, because `mn -c` would delete them.

```bash
sudo python3 switch_settings.py status           # What is set, and by whom
sudo python3 switch_settings.py off --restart    # Undoes it
SWITCH_SETTINGS=off ./start.sh                   # Changes nothing. What an earlier start has set stays until "off"
```

The setting is a file of systemd, `/etc/systemd/system/ovs-vswitchd.service.d/synguard.conf`. If there is a file with this name that differs
from ours in a single character, or another file sets the variable, both stay as they are, `on` and `off` say so and end with the result 1.
`status` shows what the running Open vSwitch uses (`now`) and what its next start will use.

`switch_settings.py on --flow-limit 50000` also limits the flows in the kernel. This is only for computers with very little memory: during
such a flood, honest users wait longer for some of their answers.

**5. Generate and Trigger Network Traffic**

Once Mininet is ready, run the traffic scenario generator in a host terminal from the repository directory:

```bash
./generate_traffic.sh
```

Then run the generated scenario in the **Mininet CLI**:

```text
mininet> source scenario.cli
```
**6. Access the Live Dashboard**

Open your browser and navigate to the monitoring UI to watch the AI detect and mitigate the attacks in real-time:
http://localhost:5173

Log in with the admin account from `.env`. Admins can add more users under **User Management**.

## 🔒 Security

* Dashboard data and live connections require a login. User management is limited to admins.
* The controller sends `X-Controller-Key` to the local inference service. The inference service passes the reports of the controller on with a separate `X-Service-Key`, which only it and the dashboard backend know. Both the XGBoost and optional LSTM services require their two keys in the process environment. Compose supplies them to XGBoost.
* An attack is blocked for 60 seconds per pair of addresses, protocol and switch port. While the flood goes on, the block is renewed for up to ten minutes, and then judged again. A host that forges many addresses is blocked on its own switch port only, and addresses that were in use before keep working. If a flood uses only the IP address of another host, that host keeps its connection to the target. At ports that the network policy does not describe, it loses the connection for 5 seconds each time if this happens more than five times within a minute, because the controller cannot tell it from a helper of the attacker any more.
* Every block is confirmed by the switch, and its counters are read every second. The dashboard shows whether a rule is only installed or really drops packets, how many it has dropped, and when it has ended or is gone. It says so when the detection is not running.
* If the AI service does not answer, the controller still applies fixed rules, see [When something fails](#when-something-fails).
* A logout ends the session on the server and in all tabs of the browser. The login page says so if the server could not be reached.
* Logins and account changes are recorded. Admins can read them at `GET /api/audit-log`.
* Compose publishes ports on loopback by default. Use an HTTPS reverse proxy for remote dashboard access. Without Docker the backend listens on `127.0.0.1` unless `LISTEN_ADDRESS` is set. The default local OpenFlow listener is `127.0.0.1:6653`. Use this plaintext profile on a trusted, single-user lab host only.

### Remote OpenFlow switches

The host controller reads these four **exported process variables**. Use a dedicated management interface, restrict inbound TCP 6653 to enrolled switches, and keep all private keys outside the repository. Run the controller directly for remote switches. The Mininet launcher uses the local profile.

```bash
export OPENFLOW_HOST=192.0.2.10  # replace with the controller's management IPv4 address
export OPENFLOW_CERT=/etc/synguard/controller.crt
export OPENFLOW_KEY=/etc/synguard/controller.key
export OPENFLOW_CA=/etc/synguard/switch-ca.crt
python3 sdn_controller.py
```

Use a dedicated switch CA and a controller certificate with its matching PEM key, readable only by the controller account. Configure each switch to use TLS, present its own certificate and trust the controller CA. See the [Open vSwitch TLS guide](https://docs.openvswitch.org/en/latest/howto/ssl/). An explicit non-loopback address requires mutual TLS. Partial TLS settings and wildcard addresses stop startup. Setting the certificate variables on loopback also enables mutual TLS. Only port 6653 is selected. Certificate trust does not bind each certificate to a specific switch ID.

The [security review](docs/security/SECURITY_REVIEW.md) lists the issues found, the evidence, and the remaining risks. Run the tests with:

```bash
python -m unittest discover -s tests        # controller and AI service
(cd synguard-dashboard/backend && npm ci && npm test)
(cd synguard-dashboard/frontend && npm ci && npm run lint && npm test)
```

The optional lab helper runs a privileged container. Use a disposable Linux lab VM, a trusted committed revision matching the AI service, and test credentials only. Start the Docker services and run `bash docs/security/mininet/run.sh HEAD basic`. The helper reads the controller key using host Python 3.

## 📂 Folder Structure
```text
SYNGUARD/
├── api_server_xgboost.py       # AI Engine (XGBoost prediction API)
├── api_server_lstm.py          # Alternative AI Engine (LSTM, not part of the Docker setup)
├── sdn_controller.py           # OS-Ken SDN Manager/Controller script: switches and packets
├── detection.py                # Part of the controller: measures, and asks the model
├── described.py                # Part of the controller: decides about ports of the network policy
├── guessing.py                 # Part of the controller: decides about all other ports
├── slow_floods.py              # Part of the controller: finds slow floods, only for warnings
├── mitigation.py               # Part of the controller: blocks, and watches what the blocks do
├── reporting.py                # Part of the controller: incidents and its own health
├── event_store.py              # Incidents that wait for the dashboard, on the disk
├── switch_rules.py             # The tables and rules on the switches
├── limits.py                   # The numbers that decide what is an attack
├── fast_openflow.py            # Faster replacements for three parts of OS-Ken
├── network_policy.py           # Reads the network policy
├── policies/                   # Policy of the network of start.sh, and an example with a router
├── telemetry/                  # Features and recordings, off by default. The same code for the live system and for a data set
├── datalab/                    # Records and checks sessions of the data set in a closed lab
├── inference_api.py            # Web API shared by both AI engines
├── control_channel.py          # Controller key and fixed limits
├── start.sh                    # Automated Launch sequence (SDN & Mininet)
├── switch_settings.py          # Keeps the memory of Open vSwitch small, can be undone
├── generate_traffic.sh         # Mininet Traffic Generator setup
├── attack_traffic.sh           # DDoS attack simulation script
├── benign_traffic.sh           # Normal network behavior simulation script
├── scenario.cli                # Mininet CLI automated commands
├── docker-compose.yml          # Container orchestration configuration
├── Dockerfile                  # Root Docker configuration
├── requirements.txt            # Python dependencies for AI and SDN
├── constraints.txt             # Exact package versions of the AI image
├── requirements-lstm.txt       # Python dependencies for the LSTM alternative
├── requirements-dataset.txt    # Python dependencies for datalab/ only
├── tests/                      # Tests for the controller and the AI service
├── .env.example                # Template for the required settings
├── .gitignore                  # Git ignore rules (protects DB & cache)
├── xgboost_model.json          # Compiled XGBoost model weights
├── docs/research/              # Analysis of the present model and its data, in Turkish
├── docs/security/              # Security review, scan results, lab scenarios and benchmark
└── synguard-dashboard/         # Full Stack Application
    ├── backend/                # Node.js Server & SQLite DB Logic
    │   ├── server.js           # Main API and WebSocket server
    │   ├── auth.js             # JWT, role and service key checks
    │   ├── incidents.js        # Incident archive
    │   ├── retention.js        # Limits the size of the archive
    │   ├── audit.js            # Audit log that survives a locked database
    │   ├── liveState.js        # Current alert and state of the detection
    │   ├── passwords.js        # Limits simultaneous password checks
    │   ├── recovery.js         # Local recovery of locked legacy accounts
    │   ├── config.js           # Reads and checks the environment variables
    │   ├── validation.js       # Input validation
    │   ├── rateLimits.js       # Login and password change limits
    │   ├── test/               # Automated security tests
    │   └── Dockerfile          # Backend container setup
    └── frontend/               # React/Vite User Interface
        ├── src/                # UI source code and components
        ├── test/               # Tests of the calculations behind the live views
        ├── nginx.conf          # Web server and security headers
        └── Dockerfile          # Frontend container setup
```

## 🔧 Troubleshooting

* **Dashboard unavailable:** Check `docker compose ps` and `docker compose logs --tail=100`. Confirm the application services are running before opening the dashboard.
* **"required variable ... is missing a value" or "Set CONTROLLER_API_KEY":** Create `.env` from `.env.example` and fill in the empty values. After an upgrade only the new `CONTROLLER_API_KEY` is missing, see [step 2](#installation).
* **"No reports from the controller" in the dashboard:** The controller is not running, or its reports do not arrive because the AI service or the backend has a problem. The controller may still block attacks, and it sends the incidents later. Check its terminal and `docker compose logs ai-backend`. A `401` from the backend means `SERVICE_API_KEY` differs between the services. Run `docker compose up -d` after changing `.env`.
* **"AI service not available":** The AI service answers, but not to predictions. See `docker compose logs ai-backend`. Controller and services must come from the same revision.
* **"Cannot connect to server" on the login page:** The address in the browser must be listed in `CORS_ORIGIN`.
* **`[SECURITY]` in the backend log:** Follow the [local account recovery steps](docs/security/SECURITY_REVIEW.md#upgrading-an-existing-installation). Changing `ADMIN_PASSWORD` alone does not reset an existing account.
* **Inference rejects the controller:** Ensure `CONTROLLER_API_KEY` matches in the controller and AI environments, recreate the AI container after changing `.env`, and restart the host controller.
* **"Too many failed attempts":** Wait 15 minutes or restart the backend.
* **Permission denied when launching a script:** Run `chmod +x start.sh generate_traffic.sh attack_traffic.sh benign_traffic.sh` from the repository directory.
* **No simulated traffic:** Verify that the controller and Mininet started successfully and that `source scenario.cli` was entered in the Mininet CLI, not the host shell.

## 🤝 Contributing
Contributions, bug reports, and feature requests are welcome. Please open an [issue](https://github.com/umtoztrk/SynGuard-SDN/issues) or submit a pull request.

## 👥 Project Contributors

* [Taha Aydın](https://github.com/ttahaydn) (`@ttahaydn`)
* [Atakan Berber](https://github.com/aetherr07) (`@aetherr07`)
* [Eren Eroğlu](https://github.com/ErenEroglu3) (`@ErenEroglu3`)
