import ssl
import socket
import sys

def test_tls12_rejection(hostname, port=443):
    print(f"[*] TC-TLS-01: Testing {hostname}:{port} for strict TLS 1.2 rejection...")
    
    context = ssl.create_default_context()
    
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    
    try:
        with socket.create_connection((hostname, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                version = ssock.version()
                
                print(f"[-] FAIL: Server accepted a strict TLS 1.2 connection.")
                return False
    except ssl.SSLError as e:
         
        print(f"[+] PASS: Server rejected TLS 1.2 handshake. (Error: {e})")
        return True
    except Exception as e:
        print(f"[!] ERROR: {e}")
        return False

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python tls1_2_negative_test.py <hostname>")
        sys.exit(1)
        
    target = sys.argv[1]
    result = test_tls12_rejection(target)
    
    if result:
        print("\nOVERALL RESULT: PASS (Vulnerability Closed)")
        sys.exit(0)
    else:
        print("\nOVERALL RESULT: FAIL (Vulnerability Open or Network Error)")
        sys.exit(1)