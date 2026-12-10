import json
import urllib2
import socket

BASE_URL = "http://127.0.0.1:8080"


# GET request to Ryu REST API, turns JSON response into python data
def get_json(endpoint):
    url = BASE_URL + endpoint

    try:
        response = urllib2.urlopen(url, timeout=5)
        data = response.read()

        if not data:
            return {}

        return json.loads(data)

    except urllib2.HTTPError as error:
        print "HTTP Error:", error.code
        print error.read()
    except urllib2.URLError as error:
        print "Connection Error:", error.reason
    except ValueError:
        print "Invalid JSON response."

    return None

# POST request containing JSON data to Ryu REST API, this handles network configuration changes
def post_json(endpoint, payload):
    url = BASE_URL + endpoint
    data = json.dumps(payload)

    request = urllib2.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"}
    )

    try:
        response = urllib2.urlopen(request, timeout=5)
        result = response.read()

        if result:
            print result
        else:
            print "Request completed."

        return True

    except urllib2.HTTPError as error:
        print "HTTP Error:", error.code
        print error.read()
    except urllib2.URLError as error:
        print "Connection Error:", error.reason

    return False

# IP checker
def valid_ipv4(address):
    try:
        socket.inet_aton(address)
        return True
    except socket.error:
        return False

# This retrieves the IDs for the switches and outputs them into the app
def show_switches():
    print "\n--- CONNECTED SWITCHES ---"

    switches = get_json("/stats/switches")

    if switches is None:
        return

    if not switches:
        print "No switches connected to Ryu."
        return

    for switch in switches:
        print "Switch DPID:", switch

# This allows the user to select a switch to be used for monitoring or firewall
def select_switch():
    switches = get_json("/stats/switches")

    if switches is None or not switches:
        print "No connected switches found."
        return None

    print "\nAvailable switches:"
    for switch in switches:
        print switch

    dpid = raw_input("Enter switch DPID: ").strip()

    if dpid not in [str(switch) for switch in switches]:
        print "Invalid switch DPID."
        return None

    return dpid

# This displays the flow entries of a switch
def show_flows():
    print "\n--- FLOW STATISTICS ---"

    dpid = select_switch()

    if dpid is None:
        return

    flows = get_json("/stats/flow/" + dpid)

    if flows is None:
        return

    print json.dumps(flows, indent=4)

# This displays the traffic from the ports of a switch, received and transmitted packets and bytes
def show_port_stats():
    print "\n--- PORT STATISTICS ---"

    dpid = select_switch()

    if dpid is None:
        return

    stats = get_json("/stats/port/" + dpid)

    if stats is None:
        return

    print json.dumps(stats, indent=4)

# Submits a drop rule to the selected switch, blocks IPv4 trraffic matching source and destination address input by the user
def add_firewall_rule():
    print "\n--- ADD FIREWALL RULE ---"

    dpid = select_switch()

    if dpid is None:
        return

    source = raw_input("Source IPv4 address: ").strip()
    destination = raw_input("Destination IPv4 address: ").strip()

    if not valid_ipv4(source) or not valid_ipv4(destination):
        print "Invalid IPv4 address."
        return

    rule = {
        "dpid": int(dpid),
        "priority": 50000,
        "match": {
            "eth_type": 2048,
            "ipv4_src": source,
            "ipv4_dst": destination
        },
        "actions": [],
        "idle_timeout": 0,
        "hard_timeout": 0
    }

    print "\nInstalling blocking rule..."

    if post_json("/stats/flowentry/add", rule):
        print "Firewall rule submitted."

# removes a firewall rule
def remove_firewall_rule():
    print "\n--- REMOVE FIREWALL RULE ---"

    dpid = select_switch()

    if dpid is None:
        return

    source = raw_input("Source IPv4 address: ").strip()
    destination = raw_input("Destination IPv4 address: ").strip()

    if not valid_ipv4(source) or not valid_ipv4(destination):
        print "Invalid IPv4 address."
        return

    rule = {
        "dpid": int(dpid),
        "priority": 50000,
        "match": {
            "eth_type": 2048,
            "ipv4_src": source,
            "ipv4_dst": destination
        },
        "out_port": "ANY",
        "out_group": "ANY"
    }

    print "\nRemoving blocking rule..."

    if post_json("/stats/flowentry/delete_strict", rule):
        print "Firewall rule removal submitted."

# Main menu of the app
def main():

    while True:
        print "SMART CAMPUS NETWORK MANAGER"
        print "[1] Network Monitoring"
        print "[2] Firewall Management"
        print "[3] Automated Port Quarantine"
        print "[4] Exit"

        choice = raw_input("\nSelect an option: ").strip()

        if choice == "1":

            print "\n--- NETWORK MONITORING ---"
            print "[1] Show Connected Switches"
            print "[2] Show Active Flows"
            print "[3] Show Port Statistics"
            print "[4] Back"

            option = raw_input("\nSelect an option: ").strip()

            if option == "1":
                show_switches()
            elif option == "2":
                show_flows()
            elif option == "3":
                show_port_stats()

        elif choice == "2":

            print "\n--- FIREWALL MANAGEMENT ---"
            print "[1] Add Firewall Rule"
            print "[2] Remove Firewall Rule"
            print "[3] Back"

            option = raw_input("\nSelect an option: ").strip()

            if option == "1":
                add_firewall_rule()
            elif option == "2":
                remove_firewall_rule()

        elif choice == "3":
            print "\nAutomated quarantine will be added in the next stage."

        elif choice == "4":
            print "Exiting application."
            break

        else:
            print "Invalid selection."


if __name__ == "__main__":
    main()
