# SWDENET-midterm_Team4

Midterm submission for swdenet, contains python scripts for Ryu-manager, for Mininet

how to run:

install git first in mininet if haven't done yet: 

update packages:

sudo apt update

sudo apt-get install git -y

cloning:

cd ~

git clone https://github.com/pdreyes2/SWDENET-midterm_Team4

cd SWDENET-midterm_Team4

Then start ryu controller with REST API in a terminal:

ryu-manager ryu.app.simple_switch_13 ryu.app.ofctl_rest

open a new terminal and run the topology:

cd SWDENET-midterm_Team4

sudo python topology.py

all recommended commands will be supplied by the script once it has finished running
