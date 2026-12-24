# The lab that records the data set: Mininet, Open vSwitch, the controller and the tools for the traffic.
# run.sh builds and starts it without any network, so nothing can leave the container.
FROM python:3.12-slim
RUN apt-get update -qq && apt-get install -y -qq \
    mininet openvswitch-switch openvswitch-testcontroller hping3 curl iproute2 iputils-ping procps kmod ethtool >/dev/null
RUN apt-get install -y -qq iptables conntrack >/dev/null
COPY constraints.txt requirements-dataset.txt /
RUN pip install -q --no-cache-dir os-ken requests -r /requirements-dataset.txt -c /constraints.txt
WORKDIR /lab
