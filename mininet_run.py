from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.topolib import TreeTopo
from mininet.log import setLogLevel
from functools import partial
from mininet.cli import CLI

def run():
    setLogLevel('info')

    topo = TreeTopo(depth=3, fanout=2)

    switch = partial(OVSSwitch, protocols='OpenFlow13')

    net = Mininet(
        topo=topo,
        controller=lambda name: RemoteController(
            name,
            ip='127.0.0.1',   # OS-Ken controller IP
            port=6653         # OpenFlow13 default port
        ),
        switch=switch,
        autoSetMacs=True
    )

    net.start()

    print("Mininet started with OS-Ken controller")

    h1 = net.get('h1')
    h2 = net.get('h2')
    h3 = net.get('h3')

    # Run processes. The scripts are started from the repository folder.
    h2.cmd('mkdir -p /tmp/synguard-www && python3 -m http.server 8080 --directory /tmp/synguard-www &')  # start server first
    h1.cmd('bash attack_traffic.sh > /dev/null 2>&1 &')      # then attack
    print(h3.cmd(f'curl -s -o /dev/null -m 5 -w "h3 reaches the server: %{{http_code}}" http://{h2.IP()}:8080'))

    CLI(net)

    net.stop()

if __name__ == '__main__':
    run()
