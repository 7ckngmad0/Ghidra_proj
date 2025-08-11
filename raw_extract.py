#!/usr/bin/env python3
"""
Raw Packet Extraction - Looking for hidden files and steganography
"""

import pyshark
import binascii
import re

def extract_raw_data(packet):
    """Extract raw data from packet"""
    raw_data = b''
    
    try:
        # Try to get raw packet data
        if hasattr(packet, 'data'):
            if packet.data:
                raw_data += packet.data.encode('latin1', errors='ignore')
        
        # Get packet length info
        if hasattr(packet, 'length'):
            print(f"   Packet length: {packet.length}")
        
        # Look for specific protocols
        if hasattr(packet, 'tcp'):
            if hasattr(packet.tcp, 'payload'):
                payload = packet.tcp.payload
                if payload:
                    raw_data += payload.encode('latin1', errors='ignore')
        
        if hasattr(packet, 'udp'):
            if hasattr(packet.udp, 'payload'):
                payload = packet.udp.payload
                if payload:
                    raw_data += payload.encode('latin1', errors='ignore')
        
        # Get the full packet as string and look for patterns
        packet_str = str(packet)
        
        # Look for file signatures
        file_signatures = {
            b'PK\x03\x04': 'ZIP',
            b'\x89PNG': 'PNG',
            b'\xff\xd8\xff': 'JPEG',
            b'GIF8': 'GIF',
            b'%PDF': 'PDF',
            b'FLAG{': 'FLAG',
            b'cybernaut': 'CYBERNAUT'
        }
        
        for sig, file_type in file_signatures.items():
            if sig in raw_data:
                print(f"   🎯 Found {file_type} signature!")
                return raw_data, True
        
        # Look for text patterns in packet string
        if 'cybernaut' in packet_str.lower():
            print(f"   🎯 Found 'cybernaut' in packet text!")
            return raw_data, True
            
        if 'flag' in packet_str.lower():
            print(f"   🔍 Found 'flag' reference in packet text!")
            
        # Look for unusual patterns
        if len(raw_data) > 100:  # Large payloads might contain files
            print(f"   📦 Large payload: {len(raw_data)} bytes")
            
    except Exception as e:
        pass
    
    return raw_data, False

def main():
    print("🔍 RAW PACKET EXTRACTION - HUNTING FOR HIDDEN FILES")
    print("=" * 60)
    
    pcap_file = "2077_captured_output.pcap"
    
    try:
        cap = pyshark.FileCapture(pcap_file)
        
        interesting_packets = []
        total_packets = 0
        
        print("📦 Analyzing raw packet data...")
        
        for packet in cap:
            total_packets += 1
            print(f"\n🔍 Packet {total_packets}:")
            
            raw_data, is_interesting = extract_raw_data(packet)
            
            if is_interesting:
                interesting_packets.append((total_packets, raw_data))
                print(f"   ⭐ MARKED AS INTERESTING!")
            
            # Show first few bytes of raw data
            if raw_data:
                hex_preview = raw_data[:32].hex()
                print(f"   Raw data preview: {hex_preview}")
                
                # Look for printable text
                printable = ''.join(chr(b) if 32 <= b <= 126 else '.' for b in raw_data[:50])
                print(f"   Printable preview: {printable}")
        
        cap.close()
        
        print(f"\n📊 EXTRACTION COMPLETE:")
        print(f"   Total packets: {total_packets}")
        print(f"   Interesting packets: {len(interesting_packets)}")
        
        if interesting_packets:
            print(f"\n🎯 INTERESTING PACKETS FOUND:")
            for packet_num, data in interesting_packets:
                print(f"   Packet {packet_num}: {len(data)} bytes")
                print(f"   Hex: {data[:100].hex()}")
                print(f"   Text: {repr(data[:100])}")
                print()
        else:
            print(f"\n💡 No obvious hidden files found")
            print(f"   The hidden message might be:")
            print(f"   - Encoded in packet timing")
            print(f"   - Hidden in packet headers")
            print(f"   - Spread across multiple packets")
            print(f"   - Using a custom encoding scheme")
        
    except Exception as e:
        print(f"❌ Error: {e}")
    
    print("\n✅ Raw extraction complete!")

if __name__ == "__main__":
    main()
