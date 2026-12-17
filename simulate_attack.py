import socket
import time

target_ip = "50.17.171.181"  # your EC2 public IP
target_port = 22
attempts = 8

print(f"Simulating {attempts} connection attempts to {target_ip}:{target_port}")

for i in range(attempts):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(3)
        sock.connect((target_ip, target_port))
        print(f"Attempt {i+1}: connected (banner exchange only, no real login)")
        sock.close()
    except Exception as e:
        print(f"Attempt {i+1}: failed - {e}")
    time.sleep(2)

print("Simulation complete.")
