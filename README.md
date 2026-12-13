# SWDENET-midterm_Team4

Midterm submission for swdenet, contains python scripts for Ryu-manager, for Mininet

how to run:

install git first in mininet if haven't done yet:

update packages:

sudo apt update

sudo apt-get install git -y

Then start ryu controller with REST API in a terminal:

ryu-manager ryu.app.simple_switch_13 ryu.app.ofctl_rest

In a new terminal, clone the repo, and run the topology:

cd ~

git clone https://github.com/pdreyes2/SWDENET-midterm_Team4

cd SWDENET-midterm_Team4

sudo python midterm_topo.py

the topology script will halt for 30 seconds (to ensure the topology finishes initializing) after executing python script

all recommended commands will be supplied by the script once it has finished running

To capture the OpenFlow traffic, on another terminal:

sudo tcpdump -i lo -s 0 -w midterm_capture.pcap 'tcp port 6633'

To open the capture:

if wireshark is not yet installed, run:

sudo apt update

sudo apt install wireshark

wireshark midterm_capture.pcap
