from mininet.topo import Topo

# This network contains a loop (s1, s2, s4, s3). The controller has no protection against loops, so every broadcast
# would circle in it. Do not use it with this controller before that is solved. start.sh uses a tree.

class DiamondTopo(Topo):
    def build(self):
        # 1. Create Switches (Nodes)
        s1 = self.addSwitch('s1')
        s2 = self.addSwitch('s2')
        s3 = self.addSwitch('s3')
        s4 = self.addSwitch('s4')

        # 2. Create Hosts
        h1 = self.addHost('h1', ip='10.0.0.1')
        h2 = self.addHost('h2', ip='10.0.0.2')
        h3 = self.addHost('h3', ip='10.0.0.3')
        h4 = self.addHost('h4', ip='10.0.0.4')

        # 3. Connect Hosts to Switches
        self.addLink(h1, s1)
        self.addLink(h2, s2)
        self.addLink(h3, s3)
        self.addLink(h4, s4)

        # 4. Connect Switches (Diamond Shape)
        self.addLink(s1, s2)
        self.addLink(s1, s3)
        self.addLink(s2, s4)
        self.addLink(s3, s4)

# Expose the topology to Mininet
topos = { 'diamond': ( lambda: DiamondTopo() ) }
