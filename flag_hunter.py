#!/usr/bin/env python3
"""
Flag Hunter - Find the complete flag with curly braces
"""

import subprocess
import json
import base64
import re

def extract_packet_details():
    """Extract detailed information about the packets containing our findings"""
    print("🔍 FLAG HUNTER - SEARCHING FOR COMPLETE FLAG FORMAT")
    print("=" * 60)
    print("🎯 Looking for the complete flag with curly braces...")
    print()
    
    # First, let's get the exact packet numbers where we found our data
    print("📦 Step 1: Finding the exact packets with our data...")
    
    try:
        # Get packet details with more fields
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
            "-e", "data.data"
        ]
        
        result = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8')
        
        if result.returncode != 0:
            print(f"❌ Error running tshark: {result.stderr}")
            return
        
        packets = json.loads(result.stdout)
        
        print(f"📊 Total packets: {len(packets)}")
        print()
        
        # Look for packets with data.data containing our Base64 strings
        target_packets = []
        
        for packet in packets:
            if 'data.data' in packet['_source']['layers']:
                data = packet['_source']['layers']['data.data']
                if any(b64 in data for b64 in ['Q1lCRVJOYXV0', 'b3Vfa2Z2a2xrZGdsdWZ1OTl0ZXgw=']):
                    target_packets.append(packet)
        
        print(f"🎯 Found {len(target_packets)} packets with our target data:")
        print()
        
        for i, packet in enumerate(target_packets, 1):
            layers = packet['_source']['layers']
            frame_num = layers.get('frame.number', 'N/A')
            frame_time = layers.get('frame.time', 'N/A')
            src_ip = layers.get('ip.src', 'N/A')
            dst_ip = layers.get('ip.dst', 'N/A')
            src_port = layers.get('tcp.srcport', 'N/A')
            dst_port = layers.get('tcp.dstport', 'N/A')
            method = layers.get('http.request.method', 'N/A')
            uri = layers.get('http.request.uri', 'N/A')
            data = layers.get('data.data', 'N/A')
            
            print(f"📦 Packet {i}:")
            print(f"   Frame: {frame_num}")
            print(f"   Time: {frame_time}")
            print(f"   Source: {src_ip}:{src_port}")
            print(f"   Destination: {dst_ip}:{dst_port}")
            print(f"   Method: {method}")
            print(f"   URI: {uri}")
            print(f"   Data: {data}")
            print()
            
            # Decode the Base64 data
            try:
                decoded = base64.b64decode(data).decode('utf-8', errors='ignore')
                print(f"   ✅ Decoded: {repr(decoded)}")
                
                # Look for flag patterns
                flag_patterns = [
                    r'FLAG\{[^}]*\}',
                    r'flag\{[^}]*\}',
                    r'Flag\{[^}]*\}',
                    r'\{[^}]*\}',
                    r'cybernaut',
                    r'CYBERNaut',
                    r'ou_kfvklkdglufu99tex0'
                ]
                
                for pattern in flag_patterns:
                    matches = re.findall(pattern, decoded, re.IGNORECASE)
                    if matches:
                        print(f"   🎯 Pattern '{pattern}' found: {matches}")
                
            except Exception as e:
                print(f"   ❌ Failed to decode: {e}")
            
            print("-" * 40)
        
        # Now let's look at surrounding packets for more context
        print("\n🔍 Step 2: Examining surrounding packets for context...")
        
        if target_packets:
            first_packet = target_packets[0]
            frame_num = int(first_packet['_source']['layers']['frame.number'])
            
            # Look at packets before and after
            context_range = 5
            start_frame = max(1, frame_num - context_range)
            end_frame = frame_num + context_range
            
            print(f"📊 Examining packets {start_frame} to {end_frame} for context...")
            
            # Get detailed info for context packets
            context_cmd = [
                "C:\\Program Files\\Wireshark\\tshark.exe",
                "-r", "2077_captured_output.pcap",
                "-T", "json",
                "-e", "frame.number",
                "-e", "data.data",
                "-e", "http.request.method",
                "-e", "http.request.uri",
                "-e", "http.response.code",
                "-e", "http.response.phrase"
            ]
            
            context_result = subprocess.run(context_cmd, capture_output=True, text=True, encoding='utf-8')
            
            if context_result.returncode == 0:
                context_packets = json.loads(context_result.stdout)
                
                for packet in context_packets:
                    layers = packet['_source']['layers']
                    frame_num_ctx = int(layers.get('frame.number', 0))
                    
                    if start_frame <= frame_num_ctx <= end_frame:
                        data = layers.get('data.data', '')
                        method = layers.get('http.request.method', '')
                        uri = layers.get('http.request.uri', '')
                        response_code = layers.get('http.response.code', '')
                        response_phrase = layers.get('http.response.phrase', '')
                        
                        print(f"\n📦 Context Packet {frame_num_ctx}:")
                        if method:
                            print(f"   HTTP {method} {uri}")
                        if response_code:
                            print(f"   Response: {response_code} {response_phrase}")
                        if data:
                            print(f"   Data: {data[:100]}{'...' if len(data) > 100 else ''}")
                            
                            # Try to decode as Base64
                            try:
                                decoded = base64.b64decode(data).decode('utf-8', errors='ignore')
                                if len(decoded) > 0:
                                    print(f"   Decoded: {repr(decoded[:100])}{'...' if len(decoded) > 100 else ''}")
                                    
                                    # Look for flag patterns in context
                                    flag_patterns = [
                                        r'FLAG\{[^}]*\}',
                                        r'flag\{[^}]*\}',
                                        r'Flag\{[^}]*\}',
                                        r'\{[^}]*\}',
                                        r'cybernaut',
                                        r'CYBERNaut'
                                    ]
                                    
                                    for pattern in flag_patterns:
                                        matches = re.findall(pattern, decoded, re.IGNORECASE)
                                        if matches:
                                            print(f"   🎯 FLAG PATTERN '{pattern}' found: {matches}")
                            except:
                                pass
        
        print("\n" + "=" * 60)
        print("🎯 ANALYSIS SUMMARY:")
        print("   • We found 'CYBERNaut' in Base64 encoded POST data")
        print("   • The user expects a flag format with curly braces {}")
        print("   • We need to examine the complete context around these packets")
        print("   • The flag might be:")
        print("     - In a different packet")
        print("     - Partially encoded across multiple packets")
        print("     - In a different format than expected")
        print("     - Requiring additional decoding steps")
        
    except Exception as e:
        print(f"❌ Error: {e}")

if __name__ == "__main__":
    extract_packet_details()
