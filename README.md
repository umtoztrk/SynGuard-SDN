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
* **Real-Time Traffic Analysis:** Collects flow statistics for traffic classification and monitoring.
* **AI-Powered Detection:** Uses XGBoost to classify network flow features as normal or DDoS traffic.
* **Containerized Application Services:** Docker Compose runs the backend, inference service, and dashboard.
* **Persistent Incident Logs:** A volume-backed SQLite database retains incident records across container restarts.
* **Live Dashboard:** React/Vite-based modern UI with WebSocket integration for live attack visualization and management.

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
4. **Backend & Database:** Node.js logs the incidents into a persistent SQLite volume and broadcasts WebSocket alerts. The controller sends an incident again until it is stored. It keeps up to 1,000 of them while the dashboard cannot be reached.
5. **Presentation Layer:** The React dashboard visualizes the data for the on-duty admin.

## 📊 Model Performance

The project evaluation reports the following XGBoost results. These are dataset-specific results, not a guarantee of performance on unseen networks.

| Metric | Reported value |
| --- | ---: |
| Accuracy | 99.6% |
| Precision | 99.2% |
| Recall | 100% |
| F1-score | 99.6% |
| ROC-AUC | 1.000 |

![XGBoost model evaluation: classification metrics, confusion matrix, feature importance, ROC and precision-recall curves](https://github.com/user-attachments/assets/b50c8e15-0525-4d49-91b7-5d893ef51f52)

**What this means for the running system:** with the values that the controller measures, the model decides exactly like one rule: an attack has packets below 128 bytes on average and more than about 16,529 packets per second. The two agreed for all of 400,000 random combinations. The table above was measured with other inputs, so it does not describe the detection in the network.

### Evaluation context

The evaluation script uses `TCP-SYNC DATASET.csv`, removes infinite and missing values, and selects four flow features: `Flow Pkts/s`, `Flow Byts/s`, `Pkt Size Avg`, and `Flow IAT Mean`. Labels containing `DDOS` are mapped to the attack class. It reserves 15% of rows with `random_state=42` and evaluates a previously saved model.

A split made when evaluating a saved model does not by itself establish an independent test set. The model's training rows must be excluded from evaluation, and related flows from the same capture or traffic-generation session should be kept in the same split. The training/evaluation overlap and session independence have not been established here. For reproducible benchmarking, record the dataset source and version, class counts, training split, model artifact, and evaluation script together.

### Known limits

* **Slow floods.** The model recognises floods of small packets (below 128 bytes on average) from about 16,500 packets per second. A fixed limit treats more than 50,000 packets per second as an attack, whatever the packets contain, and less than 10 as normal. Small packets from several hosts to one target are added up and may not exceed 50,000 per second together. A flood of larger packets below that limit is found only if the target answers it with small ones, as it does with SYN packets. Others, such as UDP floods, are missed. This needs a model trained on such attacks.
* **Busy services and fast networks.** A service that exchanges more than about 16,500 small packets per second with one client, such as a cache or a DNS server, looks like a flood and is blocked. The confirmations of downloads are recognised. The limits were measured in Mininet, where one packet can carry 64 KB. With normal 1,500 byte frames, a transfer of more than about 600 Mbit/s exceeds 50,000 packets per second and is blocked as well.
* **Changing identities.** Each new combination of addresses gets about a second until it is measured, and no limit covers the port behind it. In a simulation, a flood of 40,000 packets per second that changed its MAC address, or the IP address it attacks, once per second reached the target for half of the time. Changing three times per second, all of it arrived and nothing was reported. Only a new IP address of the sender is refused after a flood.
* **IPv4 only.** The switches drop IPv6 packets, so IPv6 does not work in this network.
* **Broadcasts and new conversations.** They have no rule on the switch, so each of these packets goes to the controller. A switch passes on at most 1,000 per second from each port. From the port where they enter the network, the controller accepts 500 broadcasts or packets to unknown targets and 300 new conversations within 10 seconds, and reports more as "Controller Overload". Everything behind a router, or behind a switch without OpenFlow, shares these limits. Protocols other than IPv4 never get a rule, so they are limited to 500 packets as well. During such a flood, new conversations of other hosts behind the same port can fail. The limit on the switch needs OpenFlow meters, which Open vSwitch supports. Without them, or in monitor mode, such a flood delays new conversations in the whole network.
* **A block covers all services** between the two addresses for 60 seconds, not only the attacked port.
* **Copied addresses.** One packet with the MAC address of another host makes the switches send the traffic of new conversations with that host to the wrong port, until the controller sees a packet of the real one again. A host that also uses its IP address is not told apart from it: three seconds of a flood with both addresses get the real one blocked for a minute.
* **Floods from many network cards.** An attacker who uses many forged cards, each slower than an honest client, can get the client blocked instead: the sum of small packets to one target is limited, and the fastest sender is stopped first.
* **Floods behind a download.** Small packets count as confirmations of a download if the other side sends at least 1,000 bytes for each of them. Up to 50,000 packets per second of a flood can hide behind a fast download from the same server.
* **Loops and VLANs.** The network must not contain loops, because broadcasts would circle in them. `custom_topo.py` has one. VLANs are not kept apart.
* **Routers.** The controller expects one address per host. Behind a router, at most 10 clients keep working while a block for forged addresses is active.

### Monitor mode

Try the detection in a new network without letting it interrupt anyone: start the controller with `MITIGATION=monitor`. It measures and reports as usual, but installs no block. Two things are still dropped: IPv6, and the packets of a new conversation after the 20th one that arrive before its rule works. The dashboard marks every incident as "Monitor only, not blocked".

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

On a new installation fill in the five empty values in `.env`. On an upgrade keep the existing file and add a new `CONTROLLER_API_KEY`.

| Variable | Required | Purpose |
| --- | --- | --- |
| `JWT_SECRET` | Yes | Signs the login tokens. At least 32 characters. Changing it logs everyone out. |
| `SERVICE_API_KEY` | Yes | Lets the AI service send results to the backend. At least 32 characters, different from `JWT_SECRET`. |
| `CONTROLLER_API_KEY` | Yes | Authenticates the SDN controller to both prediction engines. Use a separate, unquoted random value of 32–128 letters, digits, underscores or hyphens. |
| `ADMIN_USERNAME` | First start | Name of the first admin. Ignored once the database has users. |
| `ADMIN_PASSWORD` | First start | Password of the first admin. At least 12 characters. |
| `CORS_ORIGIN` | No | Addresses the dashboard is opened from, separated by commas, without a trailing slash. Default `http://localhost:5173,http://127.0.0.1:5173`. |
| `VITE_API_URL` | No | Backend address used by the browser. Default `http://localhost:3001`. Rebuild after changing it. |
| `BIND_ADDRESS` | No | Network address of the dashboard and backend ports. Default `127.0.0.1` (this computer only). |
| `TRUST_PROXY` | No | Number of reverse proxies in front of the backend. Default `0`. |

Generate each secret separately, for example with `openssl rand -hex 48`. Never commit `.env`. Remove the bootstrap admin credentials from the file after provisioning and recreate the backend container. The host controller checks for duplicate keys in the adjacent `.env` and uses only its own key. An exported `CONTROLLER_API_KEY` takes precedence. Do not source the file into a shell.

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
* An attack is blocked for 60 seconds per pair of addresses. A host that forges many addresses is blocked on its own switch port only, and addresses that were in use before keep working. If a flood uses only the IP address of another host, that host keeps its connection to the target. If this happens more than five times within a minute, it loses the connection for 5 seconds each time, because the controller cannot tell it from a helper of the attacker any more.
* Every block is confirmed by the switch. The dashboard shows whether an attack is really blocked, and says so when the detection is not running.
* If the AI service does not answer, the controller still applies the fixed limit of 50,000 packets per second.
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
├── sdn_controller.py           # OS-Ken SDN Manager/Controller script
├── inference_api.py            # Web API shared by both AI engines
├── control_channel.py          # Controller key and fixed limits
├── start.sh                    # Automated Launch sequence (SDN & Mininet)
├── generate_traffic.sh         # Mininet Traffic Generator setup
├── attack_traffic.sh           # DDoS attack simulation script
├── benign_traffic.sh           # Normal network behavior simulation script
├── scenario.cli                # Mininet CLI automated commands
├── docker-compose.yml          # Container orchestration configuration
├── Dockerfile                  # Root Docker configuration
├── requirements.txt            # Python dependencies for AI and SDN
├── constraints.txt             # Exact package versions of the AI image
├── requirements-lstm.txt       # Python dependencies for the LSTM alternative
├── tests/                      # Tests for the controller and the AI service
├── .env.example                # Template for the required settings
├── .gitignore                  # Git ignore rules (protects DB & cache)
├── xgboost_model.json          # Compiled XGBoost model weights
├── docs/security/              # Security review, scan results and scripts
└── synguard-dashboard/         # Full Stack Application
    ├── backend/                # Node.js Server & SQLite DB Logic
    │   ├── server.js           # Main API and WebSocket server
    │   ├── auth.js             # JWT, role and service key checks
    │   ├── incidents.js        # Incident archive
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
* **"required variable ... is missing a value":** Create `.env` from `.env.example` and fill in the empty values.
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
