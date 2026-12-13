import json
import urllib2
import socket
import threading
import time

BASE_URL = "http://127.0.0.1:8080"

# Auto quarantine vars
quarantine_status = {}
monitor_stop = threading.Event()
monitor_thread = None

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

# Retrieves the received-byte counter for a specific switch port
def get_port_traffic(dpid, port_no):

    stats = get_json("/stats/port/" + str(dpid))

    if stats is None:
        return None

    entries = stats.get(str(int(dpid)), [])

    for port in entries:
        try:
            number = int(port.get("port_no", -1))
        except (ValueError, TypeError):
            continue
        if number == int(port_no):
            return int(port.get("rx_bytes", 0))

    print "Unable to retrieve port statistics."
    return None


# Installs temporary OpenFlow drop rule for a suspicious host
def quarantine_host(dpid, port_no, source, duration):

    rule = {
        "dpid": int(dpid),
        "priority": 60000,
        "match": {
            "in_port": int(port_no),
            "eth_type": 2048,
            "ipv4_src": source
        },
        "actions": [],
        "idle_timeout": 0,
        "hard_timeout": int(duration)
    }

    if post_json("/stats/flowentry/add", rule):

        key = (str(dpid), int(port_no), source)

        quarantine_status[key] = time.time() + duration

        print "\n*** QUARANTINE ALERT ***"
        print "Suspicious host:", source
        print "Switch DPID:", dpid
        print "Ingress port:", port_no
        print "Quarantine duration:", duration, "seconds"

        return True

    return False


# Monitors host's incoming traffic and activates quarantine when traffic is exceeded
def monitor_worker(dpid, port_no, source, threshold, duration):

    previous = get_port_traffic(dpid, port_no)

    if previous is None:
        print "Monitoring stopped: unable to retrieve port statistics."
        return

    previous_time = time.time()

    print "\nTraffic monitoring started."
    print "Monitoring host:", source
    print "Threshold:", threshold, "Mbps"

    while not monitor_stop.is_set():

        time.sleep(2)

        if monitor_stop.is_set():
            break

        current = get_port_traffic(dpid, port_no)

        if current is None:
            continue

        current_time = time.time()

        elapsed = current_time - previous_time

        if elapsed <= 0:
            continue

        traffic_rate = ((current - previous) * 8.0) / (
            elapsed * 1000000.0
        )

        previous = current
        previous_time = current_time

        print "Traffic rate: %.2f Mbps" % traffic_rate

        key = (str(dpid), int(port_no), source)

        # Check whether the previous quarantine has expired
        if key in quarantine_status:

            if current_time >= quarantine_status[key]:
                del quarantine_status[key]
                print "\n*** QUARANTINE EXPIRED ***"
                print "Traffic can resume for:", source

        # Trigger quarantine if traffic exceeds the threshold
        if traffic_rate >= threshold and key not in quarantine_status:

            print "\n*** TRAFFIC ANOMALY DETECTED ***"

            quarantine_host(
                dpid,
                port_no,
                source,
                duration
            )

    print "\nTraffic monitoring stopped."


# Starts background traffic monitoring
def start_quarantine_monitor():

    global monitor_thread

    if monitor_thread is not None and monitor_thread.isAlive():
        print "A quarantine monitor is already running."
        return

    dpid = select_switch()

    if dpid is None:
        return

    source = raw_input("Enter monitored host IPv4 address: ").strip()

    if not valid_ipv4(source):
        print "Invalid IPv4 address."
        return

    # Shows available switch ports
    descriptions = get_json("/stats/portdesc/" + str(dpid))

    if descriptions is None:
        print "Unable to retrieve switch port descriptions."
        return

    ports = descriptions.get(str(int(dpid)), [])

    print "\nAvailable switch ports:"

    for port in ports:
        print "Port:", port.get("port_no"), "| Name:", port.get("name")

    try:
        port_no = int(raw_input("\nEnter host ingress port number: "))
        threshold = float(raw_input("Traffic threshold (Mbps): "))
        duration = int(raw_input("Quarantine duration (seconds): "))

        if port_no <= 0 or threshold <= 0 or duration <= 0:
            print "Values must be greater than zero."
            return

    except ValueError:
        print "Invalid numerical input."
        return

    valid_ports = [
        int(port.get("port_no"))
        for port in ports
        if str(port.get("port_no")).isdigit()
    ]

    if port_no not in valid_ports:
        print "Invalid switch port."
        return

    monitor_stop.clear()

    monitor_thread = threading.Thread(
        target=monitor_worker,
        args=(dpid, port_no, source, threshold, duration)
    )

    monitor_thread.setDaemon(True)
    monitor_thread.start()

    print "Quarantine monitoring is now running."


# Stops background traffic monitoring thread
def stop_quarantine_monitor():

    if monitor_thread is not None and monitor_thread.isAlive():
        monitor_stop.set()
        print "Stopping quarantine monitoring..."
    else:
        print "No active monitoring process."


# Displays hosts currently quarantined and their remaining timeout
def view_quarantine_status():

    print "\n--- QUARANTINE STATUS ---"

    current_time = time.time()

    if not quarantine_status:
        print "No active quarantines."
        return

    for key in list(quarantine_status.keys()):

        remaining = quarantine_status[key] - current_time

        if remaining <= 0:
            del quarantine_status[key]
            print "Expired quarantine:", key[2]
        else:
            print "Host:", key[2]
            print "Switch DPID:", key[0]
            print "Port:", key[1]
            print "Remaining:", int(remaining), "seconds"
            print "Status: QUARANTINED"


# Automated quarantine menu
def quarantine_menu():

    while True:

        print "\n--- AUTOMATED PORT QUARANTINE ---"
        print "[1] Start Quarantine Monitoring"
        print "[2] Stop Quarantine Monitoring"
        print "[3] View Quarantine Status"
        print "[4] Back"

        choice = raw_input("\nSelect an option: ").strip()

        if choice == "1":
            start_quarantine_monitor()

        elif choice == "2":
            stop_quarantine_monitor()

        elif choice == "3":
            view_quarantine_status()

        elif choice == "4":
            break

        else:
            print "Invalid selection."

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
            quarantine_menu()

        elif choice == "4":
            print "Exiting application."
            break

        else:
            print "Invalid selection."


if __name__ == "__main__":
    main()
