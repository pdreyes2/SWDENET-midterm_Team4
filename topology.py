import time
from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.link import TCLink
from mininet.cli import CLI
from mininet.log import setLogLevel
from mininet.log import info

Con_IP = '127.0.0.1'
Con_Port = '6653'
T1 = dict(bw=100, delay='1ms')
T2 = dict(bw=50, delay='5ms')

Switches = [
    ('s1', '0000000000001000', 'Core', '0x1000'),
    ('s2', '0000000000002000', 'Admin', '0x8000'),
    ('s3', '0000000000003000', 'IT labs', '0x8000'),
    ('s4', '0000000000004000', 'Faculty', '0x8000'),
    ('s5', '0000000000005000', 'Wi-fi', '0x8000'),
]

Zones = [ # Switch 1 excluded, it serves as the core with 0 hosts
    ('s2', 2, 'admin', 4, T2),
    ('s3', 3, 'it', 8, T2),
    ('s4', 4, 'faculty', 4, T2),
    ('s5', 5, 'wifi', 4, T2),
]

topology = [('s1', 's2'), ('s1', 's3'), ('s1', 's4'), ('s1', 's5'), ]
loop = [('s2', 's3')]

def build():
    net = Mininet(controller=None, switch=OVSSwitch, link=TCLink, autoSetMacs=False, build=False)

    net.addController('c0', controller=RemoteController, ip=Con_IP, port=Con_Port)

    sw = {}
    for name, dpid, _zone, _prio in Switches:
        sw[name] = net.addSwitch(name, dpid=dpid, protocols='OpenFlow13', failMode='secure')
    
    for a, b in topology:
        net.addLink(sw[a], sw[b], **T1)
    for a, b in loop:
        net.addLink(sw[a], sw[b], **T1)
    
    # This handles automated generation and distribution of IP addresses across all hosts
    hosts = []
    for swname, octet, prefix, count, tier in Zones:
        for i in range(1, count + 1):
            h = net.addHost('%s%d' % (prefix, i), ip='10.0.%d.%d/16' % (octet, i),
 mac='00:00:00:00:%02x:%02x' % (octet, i))
            net.addLink(sw[swname], h, **tier)
            hosts.append(h)
    return net

def enable_stp(net):
    for name, _dpid, _zone, prio in Switches:
        s = net.get(name)
        s.cmd('ovs-vsctl set bridge %s stp_enable=true '
              'other_config:stp-priority=%s '
              'other_config:stp-hello-time=1 '
              'other_config:stp-max-age=6 '
              'other_config:stp-forward-delay=4' % (name, prio))
    
def main():
    setLogLevel('info')
    net = build()
    net.start()
    enable_stp(net)

    time.sleep(30)

    info(
        '\n*** Smart Campus Topology Ready ***\n'
        'Hosts: 20 | Switches: 5 | OpenFlow: 1.3\n\n'
        'Suggested commands:\n'
        'pingall\n'
        'wifi1 ping -c 10 it1\n'
        'iperf wifi1 it1\n'
        'link s1 s2 down\n'
        'link s1 s2 up\n'
        'sh ovs-ofctl -O OpenFlow13 dump-flows s1\n'
    )

    CLI(net)
    net.stop()

if __name__ == '__main__':
    main()