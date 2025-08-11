#!/usr/bin/env python3
"""
Field Explorer - See what fields are available in tshark output
"""

import subprocess
import json

def explore_fields():
    """Explore what fields are available in tshark output"""
    print("🔍 FIELD EXPLORER - SEEING WHAT'S AVAILABLE IN TSHARK OUTPUT")
    print("=" * 60)
    
    # Get a sample packet with all available fields
    cmd = [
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
        "-e", "data.data",
        "-e", "data.text",
        "-e", "data",
        "-e", "text",
        "-e", "raw"
    ]
    
    print("📦 Running tshark with multiple field options...")
    print()
    
    result = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8')
    
    if result.returncode != 0:
        print(f"❌ Error running tshark: {result.stderr}")
        return
    
    try:
        packets = json.loads(result.stdout)
        print(f"📊 Total packets: {len(packets)}")
        print()
        
        # Show the structure of the first few packets
        for i, packet in enumerate(packets[:3], 1):
            print(f"📦 Packet {i} structure:")
            layers = packet['_source']['layers']
            
            for layer_name, layer_data in layers.items():
                print(f"   Layer: {layer_name}")
                if isinstance(layer_data, dict):
                    for field_name, field_value in layer_data.items():
                        if field_name in ['data.data', 'data.text', 'data', 'text', 'raw']:
                            print(f"     {field_name}: {repr(field_value)}")
                        else:
                            print(f"     Value: {field_value}")
                else:
                    print(f"     Value: {layer_data}")
                print()
            
            print("-" * 40)
        
        # Now let's try to find our Base64 strings in any field
        print("🔍 Searching for our Base64 strings in all available fields...")
        print()
        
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
            
            if found_in_packet:
                print("-" * 40)
        
        # Let's also try a different approach - get raw hex data
        print("🔍 Trying to get raw hex data from packets...")
        print()
        
        hex_cmd = [
            "C:\\Program Files\\Wireshark\\tshark.exe",
            "-r", "2077_captured_output.pcap",
            "-T", "json",
            "-e", "frame.number",
            "-e", "data"
        ]
        
        hex_result = subprocess.run(hex_cmd, capture_output=True, text=True, encoding='utf-8')
        
        if hex_result.returncode == 0:
            hex_packets = json.loads(hex_result.stdout)
            print(f"📊 Hex analysis - Total packets: {len(hex_packets)}")
            
            for packet in hex_packets[:5]:  # Look at first 5 packets
                layers = packet['_source']['layers']
                frame_num = layers.get('frame.number', 'N/A')
                data = layers.get('data', 'N/A')
                
                print(f"📦 Packet {frame_num}:")
                print(f"   Data field: {data}")
                if data != 'N/A':
                    print(f"   Data length: {len(data)}")
                    print(f"   First 100 chars: {data[:100]}")
                print()
        
    except Exception as e:
        print(f"❌ Error parsing JSON: {e}")
        print(f"Raw output: {result.stdout[:500]}...")

if __name__ == "__main__":
    explore_fields()
