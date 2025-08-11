#!/usr/bin/env python3
"""
Deep Hunt - Aggressive PCAP Analysis for Hidden Messages
"""

import pyshark
import re
import base64
import binascii

def try_all_encodings(data):
    """Try multiple encoding/decoding techniques"""
    results = []
    
    # Convert to bytes for manipulation
    try:
        if isinstance(data, str):
            data_bytes = data.encode('latin1', errors='ignore')
        else:
            data_bytes = data
    except:
        return results
    
    # Try different XOR keys (including single-byte repeating)
    for key in range(256):
        try:
            xor_result = bytes(b ^ key for b in data_bytes)
            decoded = xor_result.decode('utf-8', errors='ignore')
            if 'cybernaut' in decoded.lower() or 'flag' in decoded.lower():
                results.append(('xor_single', key, decoded))
        except:
            pass
    
    # Try repeating key XOR (common in CTFs)
    common_keys = b'cybernaut', b'flag', b'ctf', b'secret'
    for key in common_keys:
        try:
            xor_result = bytes(data_bytes[i] ^ key[i % len(key)] for i in range(len(data_bytes)))
            decoded = xor_result.decode('utf-8', errors='ignore')
            if 'cybernaut' in decoded.lower() or 'flag' in decoded.lower():
                results.append(('xor_repeating', key, decoded))
        except:
            pass
    
    # Try bit shifting
    for shift in range(1, 8):
        try:
            shifted = bytes((b << shift) & 0xFF for b in data_bytes)
            decoded = shifted.decode('utf-8', errors='ignore')
            if 'cybernaut' in decoded.lower() or 'flag' in decoded.lower():
                results.append(('left_shift', shift, decoded))
        except:
            pass
        
        try:
            shifted = bytes((b >> shift) & 0xFF for b in data_bytes)
            decoded = shifted.decode('utf-8', errors='ignore')
            if 'cybernaut' in decoded.lower() or 'flag' in decoded.lower():
                results.append(('right_shift', shift, decoded))
        except:
            pass
    
    # Try bit flipping
    try:
        flipped = bytes(b ^ 0xFF for b in data_bytes)
        decoded = flipped.decode('utf-8', errors='ignore')
        if 'cybernaut' in decoded.lower() or 'flag' in decoded.lower():
            results.append(('bit_flip', None, decoded))
    except:
        pass
    
    # Try ROT13-like shifts
    for shift in range(1, 26):
        try:
            rotated = ''
            for char in data:
                if char.isalpha():
                    if char.isupper():
                        rotated += chr((ord(char) - ord('A') + shift) % 26 + ord('A'))
                    else:
                        rotated += chr((ord(char) - ord('a') + shift) % 26 + ord('a'))
                else:
                    rotated += char
            if 'cybernaut' in rotated.lower() or 'flag' in rotated.lower():
                results.append(('caesar', shift, rotated))
        except:
            pass
    
    return results

def analyze_packet_deep(packet):
    """Deep analysis of a single packet"""
    findings = []
    
    try:
        # Get all packet data as string
        packet_str = str(packet)
        
        # Look for direct patterns
        if 'cybernaut' in packet_str.lower():
            findings.append(('direct', 'cybernaut', packet_str))
        
        if 'flag' in packet_str.lower():
            findings.append(('direct', 'flag', packet_str))
        
        # Extract all Base64-like strings
        b64_pattern = re.compile(r'[A-Za-z0-9+/]{4,}={0,2}')
        b64_matches = b64_pattern.findall(packet_str)
        
        for b64 in b64_matches:
            try:
                decoded = base64.b64decode(b64).decode(errors='ignore')
                
                # Try all encoding techniques
                encoding_results = try_all_encodings(decoded)
                for method, key, result in encoding_results:
                    findings.append(('b64_decoded', f'{method}_{key}', result))
                    
            except:
                pass
        
        # Look for hex strings
        hex_pattern = re.compile(r'[0-9a-fA-F]{8,}')
        hex_matches = hex_pattern.findall(packet_str)
        
        for hex_str in hex_matches:
            try:
                decoded = binascii.unhexlify(hex_str).decode(errors='ignore')
                encoding_results = try_all_encodings(decoded)
                for method, key, result in encoding_results:
                    findings.append(('hex_decoded', f'{method}_{key}', result))
            except:
                pass
        
        # Look for binary data patterns
        if hasattr(packet, 'data'):
            try:
                data = packet.data
                if data:
                    encoding_results = try_all_encodings(data)
                    for method, key, result in encoding_results:
                        findings.append(('packet_data', f'{method}_{key}', result))
            except:
                pass
                
    except Exception as e:
        pass
    
    return findings

def main():
    print("🔍 DEEP HUNT - AGGRESSIVE PCAP ANALYSIS")
    print("=" * 60)
    print("🎯 Looking for hidden messages like 'cybernaut'...")
    print()
    
    pcap_file = "2077_captured_output.pcap"
    
    try:
        cap = pyshark.FileCapture(pcap_file)
        
        all_findings = []
        packet_count = 0
        
        print("📦 Analyzing packets...")
        for packet in cap:
            packet_count += 1
            findings = analyze_packet_deep(packet)
            all_findings.extend(findings)
            
            if findings:
                print(f"   Packet {packet_count}: Found {len(findings)} interesting items")
        
        cap.close()
        
        print(f"\n📊 ANALYSIS COMPLETE:")
        print(f"   Packets analyzed: {packet_count}")
        print(f"   Total findings: {len(all_findings)}")
        
        if all_findings:
            print(f"\n🎯 INTERESTING FINDINGS:")
            for i, (source, method, data) in enumerate(all_findings, 1):
                print(f"   {i}. Source: {source}, Method: {method}")
                print(f"      Data: {repr(data)}")
                print()
        else:
            print(f"\n❌ No hidden messages found")
            print(f"💡 The PCAP might contain:")
            print(f"   - Steganography in packet payloads")
            print(f"   - Hidden files in packet data")
            print(f"   - Timing-based steganography")
            print(f"   - Other encoding schemes")
        
    except Exception as e:
        print(f"❌ Error: {e}")
    
    print("\n✅ Deep hunt complete!")

if __name__ == "__main__":
    main()
