import http.client #TO COMMUNICATE WITH OTHER COMPUTERS
import threading #TO RUN OTHER TASKS IN BACKGROUND TO RUN MULTIPLE TASKS AT ONCE 
import time #WAIT FOR SOMETIMES

# . = this folder
from . import config 
from . import screen
from . import seal


def send_to_main(kind, my_ip, data): #KIND MEANS TYPE OF MESSAGE "scan" OR "heartbeat" OR "attack"
    """Send one sealed message to KAVACH Main. Returns True if Main accepted it."""
    body, message_seal = seal.pack(kind, my_ip, data)  #SEAL.PACK IS USED TO PACK THE DATA INTO A MESSAGE AND CREATE A SEAL FOR IT
    try:
        connection = http.client.HTTPConnection(config.MAIN_IP, config.RECEIVER_PORT,
                                                timeout=5, source_address=(my_ip, 0)) #CREATE A CONNECTION TO KAVACH MAIN   
        connection.request("POST", "/report", body=body,
                           headers={"Content-Type": "application/json", "X-KAVACH-Seal": message_seal}) #SEND THE MESSAGE TO KAVACH MAIN WITH THE BODY AND SEAL IN THE HEADER
        accepted = connection.getresponse().status == 200 #CHECK IF THE RESPONSE STATUS IS 200 (OK) MEANS MAIN ACCEPTED THE MESSAGE
        connection.close()
    except OSError: #IF THERE IS AN OS ERROR (E.G., NETWORK ISSUE)
        accepted = False
    if not accepted and kind == "attack": #IF THE MESSAGE IS OF TYPE "attack" AND MAIN DID NOT ACCEPT IT, WARN THE USER
        screen.warn(f"Could not reach KAVACH Main at {config.MAIN_IP}:{config.RECEIVER_PORT} "
                    "(is it running, and is AGENT_KEY the same on both?)")
    return accepted


HEARTBEAT_SECONDS = 30


def start_heartbeat(my_ip, machine):
    """Every 30 seconds: send the scan results until Main has them, then 'I am alive'.
    (So it does not matter if the agent starts before KAVACH Main.)"""
    def beat():
        scan_delivered = False
        while True:
            if not scan_delivered:
                scan_delivered = send_to_main("scan", my_ip, machine)
                if scan_delivered:
                    screen.good("Scan results sent to KAVACH Main")
            else:
                send_to_main("heartbeat", my_ip, {})
            time.sleep(HEARTBEAT_SECONDS)
    threading.Thread(target=beat, daemon=True).start() #DAEMON IS STOP THE THREAD WHEN THE MAIN PROGRAM EXITS, SO IT DOES NOT BLOCK EXITING
