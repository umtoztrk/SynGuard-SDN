#!/bin/bash

echo "=================================================="
echo "🚀 SYNGUARD SDN-IDS LAUNCH SEQUENCE"
echo "=================================================="

# Check the controller key before touching the current Mininet network.
python3 -c 'from control_channel import host_key; host_key()' || exit 1
command -v gnome-terminal > /dev/null || { echo "[!] gnome-terminal is missing. Run the two commands of this script in your own terminals."; exit 1; }

# 0. Cleanup
echo "[*] Cleaning up Mininet artifacts..."
# "mn -c" deletes every bridge of Open vSwitch, not only s1, s2 and so on of Mininet
if BRIDGES="$(sudo ovs-vsctl --timeout=10 list-br 2>/dev/null)"; then OTHERS="$(echo "$BRIDGES" | grep -vE '^(s[0-9]+)?$' | tr '\n' ' ')"
else OTHERS="(Open vSwitch does not answer)"; fi
RESTART=--restart
if [ -n "$OTHERS" ]; then
  echo "[!] Open vSwitch may have bridges that are not from Mininet: $OTHERS. They stay, so nothing is cleaned up and Open vSwitch is not restarted."
  RESTART=
else
  sudo mn -c > /dev/null 2>&1
fi

# Keeps the memory of Open vSwitch small under a flood, see switch_settings.py. SWITCH_SETTINGS=off changes nothing: what an earlier start has
# set stays until "sudo python3 switch_settings.py off --restart"
if [ "${SWITCH_SETTINGS:-on}" != off ]; then sudo python3 switch_settings.py on $RESTART || true; fi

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
