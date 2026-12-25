#!/bin/bash

echo "=================================================="
echo "🚀 SYNGUARD SDN-IDS LAUNCH SEQUENCE"
echo "=================================================="

# Check the controller key before touching the current Mininet network.
python3 -c 'from control_channel import host_key; host_key()' || exit 1
command -v gnome-terminal > /dev/null || { echo "[!] gnome-terminal is missing. Run the two commands of this script in your own terminals."; exit 1; }

# 0. Cleanup
echo "[*] Cleaning up Mininet artifacts..."
sudo mn -c > /dev/null 2>&1

# Keeps the memory of Open vSwitch small under a flood, see switch_settings.py. SWITCH_SETTINGS=off skips it, "switch_settings.py off" undoes it
if [ "${SWITCH_SETTINGS:-on}" != off ]; then sudo python3 switch_settings.py on --restart || true; fi

# 1. SDN Controller
# The policy tells it where the switch ports of the network below lead
echo "[+] 1. Starting SDN Controller..."
gnome-terminal --title="SDN Controller" -- bash -c "NETWORK_POLICY='${NETWORK_POLICY:-policies/start-topology.json}' python3 sdn_controller.py; exec bash"

sleep 3

# 2. Mininet Topology
# --nolistenport: otherwise every switch accepts OpenFlow commands from the network without a login
echo "[+] 2. Building Mininet Topology..."
gnome-terminal --title="Mininet Topology" -- bash -c "sudo mn --nolistenport --topo tree,depth=3,fanout=2 --mac --controller remote,ip=127.0.0.1,port=6653 --switch ovs,protocols=OpenFlow13; exec bash"

# 3. AI API Server
#sleep 3
#echo "[+] 3. Starting AI API Server..."
#gnome-terminal --title="XGBoost API Server" -- bash -c "python3 api_server_xgboost.py; exec bash"

echo "=================================================="
echo "[+] All systems successfully launched! 😎🔥"
echo "=================================================="
