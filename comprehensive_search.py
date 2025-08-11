#!/usr/bin/env python3
"""
Comprehensive Search - Find our Base64 data using multiple approaches
"""

import subprocess
import json
import base64
import re

def comprehensive_search():
    """Search for our Base64 data using multiple approaches"""
    print("🔍 COMPREHENSIVE SEARCH - FINDING OUR BASE64 DATA")
    print("=" * 60)
    
    # Approach 1: Get all available fields and search through them
    print("📦 Approach 1: Searching through all available fields...")
    
    cmd1 = [
        "C:\\Program Files\\Wireshark\\tshark.exe",
        "-r", "2077_captured_output.pcap",
        "-T", "json",
        "-e", "frame.number",
        "-e", "frame.time",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "tcp.srcport",
        "-e", "tcp.dstport",
        "-e", "http.request.method",
        "-e", "http.request.uri",
        "-e", "http.response.code",
        "-e", "http.response.phrase",
        "-e", "data.data",
        "-e", "data.text",
        "-e", "data",
        "-e", "text",
        "-e", "raw"
    ]
    
    result1 = subprocess.run(cmd1, capture_output=True, text=True, encoding='utf-8')
    
    if result1.returncode == 0:
        try:
            packets = json.loads(result1.stdout)
            print(f"📊 Total packets: {len(packets)}")
            
            target_strings = ['Q1lCRVJOYXV0', 'b3Vfa2Z2a2xrZGdsdWZ1OTl0ZXgw=']
            
            for i, packet in enumerate(packets, 1):
                layers = packet['_source']['layers']
                found_in_packet = False
                
                for layer_name, layer_data in layers.items():
                    if isinstance(layer_data, dict):
                        for field_name, field_value in layer_data.items():
                            if isinstance(field_value, str):
                                for target in target_strings:
                                    if target in field_value:
                                        if not found_in_packet:
                                            print(f"🎯 Packet {i} contains our target data:")
                                            found_in_packet = True
                                        print(f"   Layer: {layer_name}")
                                        print(f"   Field: {field_name}")
                                        print(f"   Value: {field_value}")
                                        print()
                            elif isinstance(field_value, list):
                                for item in field_value:
                                    if isinstance(item, str):
                                        for target in target_strings:
                                            if target in item:
                                                if not found_in_packet:
                                                    print(f"🎯 Packet {i} contains our target data:")
                                                    found_in_packet = True
                                                print(f"   Layer: {layer_name}")
                                                print(f"   Field: {field_name}")
                                                print(f"   Value: {item}")
                                                print()
                
                if found_in_packet:
                    print("-" * 40)
        except Exception as e:
            print(f"❌ Error parsing JSON: {e}")
    
    # Approach 2: Try to get raw hex data and search for Base64 patterns
    print("\n📦 Approach 2: Searching raw hex data for Base64 patterns...")
    
    cmd2 = [
        "C:\\Program Files\\Wireshark\\tshark.exe",
        "-r", "2077_captured_output.pcap",
        "-T", "json",
        "-e", "frame.number",
        "-e", "data"
    ]
    
    result2 = subprocess.run(cmd2, capture_output=True, text=True, encoding='utf-8')
    
    if result2.returncode == 0:
        try:
            packets = json.loads(result2.stdout)
            print(f"📊 Total packets with data: {len(packets)}")
            
            for packet in packets:
                layers = packet['_source']['layers']
                frame_num = layers.get('frame.number', ['N/A'])[0]
                data = layers.get('data', ['N/A'])[0]
                
                if data != 'N/A':
                    # Look for Base64 patterns in hex data
                    # Base64 strings in hex would appear as their ASCII representation
                    # Let's convert hex to ASCII and search
                    try:
                        # Convert hex to bytes
                        hex_data = data.replace(':', '')  # Remove colons if present
                        if len(hex_data) % 2 == 0:  # Ensure even length
                            raw_bytes = bytes.fromhex(hex_data)
                            ascii_data = raw_bytes.decode('ascii', errors='ignore')
                            
                            # Search for Base64 patterns
                            for target in target_strings:
                                if target in ascii_data:
                                    print(f"🎯 Found Base64 in hex data of packet {frame_num}:")
                                    print(f"   Target: {target}")
                                    print(f"   ASCII data: {ascii_data[:200]}...")
                                    print()
                                    
                                    # Look for flag patterns around this
                                    flag_patterns = [
                                        r'FLAG\{[^}]*\}',
                                        r'flag\{[^}]*\}',
                                        r'Flag\{[^}]*\}',
                                        r'\{[^}]*\}'
                                    ]
                                    
                                    for pattern in flag_patterns:
                                        matches = re.findall(pattern, ascii_data, re.IGNORECASE)
                                        if matches:
                                            print(f"   🎯 FLAG PATTERN '{pattern}' found: {matches}")
                                    
                                    print("-" * 40)
                    except Exception as e:
                        pass  # Skip if conversion fails
        except Exception as e:
            print(f"❌ Error parsing hex JSON: {e}")
    
    # Approach 3: Try to get HTTP POST data specifically
    print("\n📦 Approach 3: Looking for HTTP POST data...")
    
    cmd3 = [
        "C:\\Program Files\\Wireshark\\tshark.exe",
        "-r", "2077_captured_output.pcap",
        "-T", "json",
        "-e", "frame.number",
        "-e", "http.request.method",
        "-e", "http.request.uri",
        "-e", "http.file_data",
        "-e", "http.request.full_uri"
    ]
    
    result3 = subprocess.run(cmd3, capture_output=True, text=True, encoding='utf-8')
    
    if result3.returncode == 0:
        try:
            packets = json.loads(result3.stdout)
            print(f"📊 Total HTTP packets: {len(packets)}")
            
            for packet in packets:
                layers = packet['_source']['layers']
                frame_num = layers.get('frame.number', ['N/A'])[0]
                method = layers.get('http.request.method', ['N/A'])[0]
                uri = layers.get('http.request.uri', ['N/A'])[0]
                file_data = layers.get('http.file_data', ['N/A'])[0]
                full_uri = layers.get('http.request.full_uri', ['N/A'])[0]
                
                if method != 'N/A' and method == 'POST':
                    print(f"📦 HTTP POST Packet {frame_num}:")
                    print(f"   Method: {method}")
                    print(f"   URI: {uri}")
                    print(f"   Full URI: {full_uri}")
                    print(f"   File Data: {file_data}")
                    print()
                    
                    # Search in file_data for our Base64 strings
                    if file_data != 'N/A':
                        for target in target_strings:
                            if target in file_data:
                                print(f"   🎯 Found Base64 in file_data: {target}")
                                print(f"   Full file_data: {file_data}")
                                print()
                                
                                # Try to decode and look for flags
                                try:
                                    decoded = base64.b64decode(file_data).decode('utf-8', errors='ignore')
                                    print(f"   ✅ Decoded: {repr(decoded)}")
                                    
                                    # Look for flag patterns
                                    flag_patterns = [
                                        r'FLAG\{[^}]*\}',
                                        r'flag\{[^}]*\}',
                                        r'Flag\{[^}]*\}',
                                        r'\{[^}]*\}'
                                    ]
                                    
                                    for pattern in flag_patterns:
                                        matches = re.findall(pattern, decoded, re.IGNORECASE)
                                        if matches:
                                            print(f"   🎯 FLAG PATTERN '{pattern}' found: {matches}")
                                except Exception as e:
                                    print(f"   ❌ Failed to decode: {e}")
                                
                                print("-" * 40)
        except Exception as e:
            print(f"❌ Error parsing HTTP JSON: {e}")
    
    print("\n" + "=" * 60)
    print("🎯 SEARCH SUMMARY:")
    print("   • We've searched through multiple approaches:")
    print("     - All available tshark fields")
    print("     - Raw hex data conversion")
    print("     - HTTP POST data specifically")
    print("   • If we still don't find our Base64 strings, they might be:")
    print("     - In a different field we haven't checked")
    print("     - Encoded differently than expected")
    print("     - Split across multiple packets")
    print("     - In a different format entirely")

if __name__ == "__main__":
    comprehensive_search()
