#!/usr/bin/env python3
"""
Extract POST Data - Focus on the packets that contain the hidden Base64 messages
"""

import pyshark
import re
import base64

def extract_post_data(packet):
    """Extract POST data from HTTP packets"""
    findings = []
    
    try:
        # Check if this is an HTTP packet
        if hasattr(packet, 'http'):
            # Look for POST requests
            if hasattr(packet.http, 'request_method'):
                if packet.http.request_method == 'POST':
                    print(f"   📝 Found POST request to: {packet.http.request_uri}")
                    
                    # Look for the data field in the POST body
                    if hasattr(packet.http, 'file_data'):
                        post_data = packet.http.file_data
                        print(f"   📦 POST data: {post_data}")
                        
                        # Extract the Base64 part after "data="
                        if 'data=' in post_data:
                            b64_part = post_data.split('data=')[1]
                            print(f"   🔍 Base64 part: {b64_part}")
                            
                            try:
                                # Decode the Base64
                                decoded = base64.b64decode(b64_part)
                                decoded_str = decoded.decode('utf-8', errors='ignore')
                                print(f"   ✅ Decoded: {repr(decoded_str)}")
                                
                                findings.append({
                                    'packet': packet.number,
                                    'base64': b64_part,
                                    'decoded': decoded_str,
                                    'raw_bytes': decoded
                                })
                                
                            except Exception as e:
                                print(f"   ❌ Failed to decode: {e}")
                    
                    # Also check the packet payload for the data
                    if hasattr(packet, 'data'):
                        data_str = str(packet.data)
                        if 'data=' in data_str:
                            # Extract from the hex representation
                            hex_data = data_str.replace(':', '')
                            try:
                                # Convert hex to bytes
                                import binascii
                                raw_bytes = binascii.unhexlify(hex_data)
                                raw_str = raw_bytes.decode('utf-8', errors='ignore')
                                
                                if 'data=' in raw_str:
                                    b64_part = raw_str.split('data=')[1].split('\r\n')[0]
                                    print(f"   🔍 Base64 from hex: {b64_part}")
                                    
                                    try:
                                        decoded = base64.b64decode(b64_part)
                                        decoded_str = decoded.decode('utf-8', errors='ignore')
                                        print(f"   ✅ Decoded: {repr(decoded_str)}")
                                        
                                        findings.append({
                                            'packet': packet.number,
                                            'base64': b64_part,
                                            'decoded': decoded_str,
                                            'raw_bytes': decoded
                                        })
                                        
                                    except Exception as e:
                                        print(f"   ❌ Failed to decode: {e}")
                                        
                            except Exception as e:
                                pass
                                
    except Exception as e:
        pass
    
    return findings

def main():
    print("🔍 EXTRACTING POST DATA - HUNTING FOR HIDDEN MESSAGES")
    print("=" * 60)
    print("🎯 Looking for POST packets with Base64 encoded data...")
    print()
    
    pcap_file = "2077_captured_output.pcap"
    
    try:
        cap = pyshark.FileCapture(pcap_file)
        
        all_findings = []
        packet_count = 0
        
        print("📦 Analyzing packets for POST data...")
        for packet in cap:
            packet_count += 1
            findings = extract_post_data(packet)
            
            if findings:
                print(f"   ⭐ Packet {packet.number}: Found {len(findings)} Base64 messages!")
                all_findings.extend(findings)
            
            # Show progress every 10 packets
            if packet_count % 10 == 0:
                print(f"   Processed {packet_count} packets...")
        
        cap.close()
        
        print(f"\n📊 EXTRACTION COMPLETE:")
        print(f"   Packets analyzed: {packet_count}")
        print(f"   Base64 messages found: {len(all_findings)}")
        
        if all_findings:
            print(f"\n🎯 HIDDEN MESSAGES FOUND:")
            print("=" * 40)
            
            for i, finding in enumerate(all_findings, 1):
                print(f"   {i}. Packet {finding['packet']}")
                print(f"      Base64: {finding['base64']}")
                print(f"      Decoded: {repr(finding['decoded'])}")
                print(f"      Raw bytes: {finding['raw_bytes'].hex()}")
                print()
            
            print("🔍 ANALYSIS:")
            print("   The first message 'CYBERNaut' is very close to 'cybernaut'!")
            print("   The second message 'ou_kfvklkdglufu99tex0' might be another flag.")
            print("   These were hidden in HTTP POST requests as Base64 encoded data.")
            
        else:
            print(f"\n❌ No POST data found")
        
    except Exception as e:
        print(f"❌ Error: {e}")
    
    print("\n✅ POST data extraction complete!")

if __name__ == "__main__":
    main()
