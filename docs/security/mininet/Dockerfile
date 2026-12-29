# Mininet, Open vSwitch and the SDN controller for testing without changing the host.
# Build and run it with run.sh. The container needs --privileged to create virtual networks.
FROM python:3.12-slim
RUN apt-get update -qq && apt-get install -y -qq \
    mininet openvswitch-switch openvswitch-testcontroller hping3 curl iproute2 iputils-ping procps kmod ethtool >/dev/null
COPY constraints.txt /constraints.txt
RUN pip install -q --no-cache-dir os-ken requests -c /constraints.txt
# The last version with the osken-manager command, only to run the controller from "main"
RUN python -m venv /old && /old/bin/pip install -q --no-cache-dir os-ken==3.1.1 requests
WORKDIR /lab
