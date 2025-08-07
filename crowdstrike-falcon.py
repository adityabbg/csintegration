from falconpy import Detects
import datetime
import json
import os
from socket import AF_UNIX, SOCK_DGRAM, socket
import logging

# User-defined variables
CLIENT_ID = 'xxxxx'
CLIENT_SECRET = 'xxxxx'
SOCKET_ADDR = "/var/ossec/queue/sockets/queue"
LOG_FILE = "/var/ossec/logs/integrations.log"
LABEL = "crowdstrike"  # Define the LABEL variable

# Configure logging
logging.basicConfig(filename=LOG_FILE, level=logging.INFO,
                    format='%(asctime)s - %(levelname)s - %(message)s')

def send_event_to_wazuh(msg, label):
    """
    Sends an event to the Wazuh socket with a dynamic label.

    Args:
        msg (str): The message to send to Wazuh (should be a JSON string).
        label (str): The label to use for the event in Wazuh.
    """
    try:
        wazuh_event = json.dumps({label: json.loads(msg)})
        string = f'1:{label}:{wazuh_event}'
        sock = socket(AF_UNIX, SOCK_DGRAM)
        sock.connect(SOCKET_ADDR)
        sock.send(string.encode())
        sock.close()
        logging.info(f"Event sent to Wazuh socket: {wazuh_event}")
    except FileNotFoundError:
        logging.error(f'Error: Unable to open socket connection at {SOCKET_ADDR}')
    except json.JSONDecodeError:
        logging.error(f'Error decoding JSON message before sending to Wazuh: {msg}')
    except Exception as e:
        logging.error(f'Error sending event to Wazuh socket: {e}')

def get_detections(client_id, client_secret):
    """
    Retrieves CrowdStrike detection IDs within a specified time range.

    Args:
        client_id (str): Your CrowdStrike API client ID.
        client_secret (str): Your CrowdStrike API client secret.

    Returns:
        list: A list of detection IDs, or None if no detections are found or an error occurs.
    """
    # Current time in UTC
    currentTime = datetime.datetime.now(datetime.timezone.utc)
    # Subtract the time interval (adjust as needed)
    startTime = currentTime - datetime.timedelta(minutes=5)
    # Format the times
    endTime = currentTime.strftime('%Y-%m-%dT%H:%M:%SZ')
    startTime = startTime.strftime('%Y-%m-%dT%H:%M:%SZ')
    logging.info(f"Time range for detection query: {startTime} to {endTime}")
    # Initialize the falconpy client
    falcon = Detects(client_id=client_id, client_secret=client_secret)
    # Filter detections by the time interval
    try:
        response = falcon.query_detects(
            filter=f"first_behavior:>='{startTime}'+first_behavior:<='{endTime}'",
            limit=100,
            sort="first_behavior|asc"
        )
        if response["status_code"] == 200:  # Code 200 indicates success
            detection_ids = response["body"]["resources"]
            if not detection_ids:  # Check if the array is empty
                logging.info("No detections found within the specified time range.")
                return None
            else:
                logging.info(f"Found {len(detection_ids)} detections.")
                return detection_ids
        else:
            logging.error(f"Error fetching detections: Status Code {response['status_code']}, Body: {response['body']}")
            return None
    except Exception as e:
        logging.error(f"An exception occurred during get_detections: {e}")
        return None

def get_detection_details(client_id, client_secret, detection_ids):
    """
    Retrieves detailed information for a list of CrowdStrike detection IDs.

    Args:
        client_id (str): Your CrowdStrike API client ID.
        client_secret (str): Your CrowdStrike API client secret.
        detection_ids (list): A list of CrowdStrike detection IDs.

    Returns:
        list: A list of detection details, or None if an error occurs.
    """
    if not detection_ids:
        logging.info("No detection IDs provided to fetch details for.")
        return None
    # Initialize the falconpy client
    falcon = Detects(client_id=client_id, client_secret=client_secret)
    # Fetch the details of the detections
    try:
        response = falcon.get_detect_summaries(ids=detection_ids)
        if response["status_code"] == 200:  # Code 200 indicates success
            logging.info(f"Successfully retrieved details for {len(detection_ids)} detections.")
            return response["body"]["resources"]
        else:
            logging.error(f"Error fetching detection details: Status Code {response['status_code']}, Body: {response['body']}")
            return None
    except Exception as e:
        logging.error(f"An exception occurred during get_detection_details: {e}")
        return None

def process_and_send_to_wazuh(detection_details, label):
    """
    Processes detection details and sends them to the Wazuh socket with a dynamic label.

    Args:
        detection_details (list): A list of CrowdStrike detection details.
        label (str): The label to use for the events.
    """
    if detection_details:
        for detail in detection_details:
            try:
                # Convert the detection detail to a JSON string
                json_payload = json.dumps(detail)
                # Send the JSON string to the Wazuh socket with the defined label
                send_event_to_wazuh(json_payload, label)
            except Exception as e:
                logging.error(f"Error processing and sending detection detail: {e}")
    else:
        logging.info("No detection details to process and send to Wazuh.")

# Execution of the code
if __name__ == '__main__':
    # Replace with your credentials if not using environment variables
    client_id = os.environ.get('CROWDSTRIKE_CLIENT_ID', CLIENT_ID)
    client_secret = os.environ.get('CROWDSTRIKE_CLIENT_SECRET', CLIENT_SECRET)
    label = os.environ.get('WAZUH_LABEL', LABEL) # Get label from environment or use default

    logging.info("Starting CrowdStrike to Wazuh integration.")
    logging.info(f"Using Wazuh Label: {label}")

    # Obtain the IDs of detections filtered by time
    detection_ids = get_detections(client_id, client_secret)
    if detection_ids:
        # Fetch the details of the detections
        detection_details = get_detection_details(client_id, client_secret, detection_ids)
        if detection_details:
            # Process and send the details to the Wazuh socket with the dynamic label
            process_and_send_to_wazuh(detection_details, label)
        else:
            logging.warning("No detection details found or error in the request.")
    else:
        logging.warning("No detections found or error in the request.")

    logging.info("CrowdStrike to Wazuh integration finished.")