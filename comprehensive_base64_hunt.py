#!/usr/bin/env python3
"""
Comprehensive Base64 Hunt - Finding hidden messages encoded in Base64
"""

import pyshark
import re
import base64
import binascii

def try_all_decodings(raw_bytes):
    """Apply all decoding techniques to raw bytes"""
    results = []
    
    # 1. Direct UTF-8 decode
    try:
        text = raw_bytes.decode('utf-8', errors='ignore')
        if 'cybernaut' in text.lower() or 'flag' in text.lower():
            results.append(('utf8_direct', text))
    except:
        pass
    
    # 2. Direct ASCII decode
    try:
        text = raw_bytes.decode('ascii', errors='ignore')
        if 'cybernaut' in text.lower() or 'flag' in text.lower():
            results.append(('ascii_direct', text))
    except:
        pass
    
    # 3. Single-byte XOR (0x00 to 0xFF)
    for key in range(256):
        try:
            xor_result = bytes(b ^ key for b in raw_bytes)
            text = xor_result.decode('utf-8', errors='ignore')
            if 'cybernaut' in text.lower() or 'flag' in text.lower():
                results.append(('xor_single', f'0x{key:02x}', text))
        except:
            pass
    
    # 4. Repeating key XOR with common CTF keys
    common_keys = [b'cyber', b'naut', b'flag', b'ctf', b'secret', b'key', b'password']
    for key in common_keys:
        try:
            xor_result = bytes(raw_bytes[i] ^ key[i % len(key)] for i in range(len(raw_bytes)))
            text = xor_result.decode('utf-8', errors='ignore')
            if 'cybernaut' in text.lower() or 'flag' in text.lower():
                results.append(('xor_repeating', key.decode(), text))
        except:
            pass
    
    # 5. Bit shifting (left and right)
    for shift in range(1, 8):
        try:
            # Left shift
            shifted = bytes((b << shift) & 0xFF for b in raw_bytes)
            text = shifted.decode('utf-8', errors='ignore')
            if 'cybernaut' in text.lower() or 'flag' in text.lower():
                results.append(('left_shift', shift, text))
        except:
            pass
        
        try:
            # Right shift
            shifted = bytes((b >> shift) & 0xFF for b in raw_bytes)
            text = shifted.decode('utf-8', errors='ignore')
            if 'cybernaut' in text.lower() or 'flag' in text.lower():
                results.append(('right_shift', shift, text))
        except:
            pass
    
    # 6. Bit flipping (NOT operation)
    try:
        flipped = bytes(b ^ 0xFF for b in raw_bytes)
        text = flipped.decode('utf-8', errors='ignore')
        if 'cybernaut' in text.lower() or 'flag' in text.lower():
            results.append(('bit_flip', None, text))
    except:
        pass
    
    # 7. Caesar cipher (ROT-like shifts)
    for shift in range(1, 26):
        try:
            rotated = ''
            for byte_val in raw_bytes:
                if 65 <= byte_val <= 90:  # Uppercase A-Z
                    rotated += chr(((byte_val - 65 + shift) % 26) + 65)
                elif 97 <= byte_val <= 122:  # Lowercase a-z
                    rotated += chr(((byte_val - 97 + shift) % 26) + 97)
                else:
                    rotated += chr(byte_val)
            
            if 'cybernaut' in rotated.lower() or 'flag' in rotated.lower():
                results.append(('caesar', shift, rotated))
        except:
            pass
    
    # 8. Reverse the bytes
    try:
        reversed_bytes = raw_bytes[::-1]
        text = reversed_bytes.decode('utf-8', errors='ignore')
        if 'cybernaut' in text.lower() or 'flag' in text.lower():
            results.append(('reverse', None, text))
    except:
        pass
    
    # 9. Try different byte orderings (little-endian vs big-endian)
    if len(raw_bytes) >= 4:
        try:
            # Interpret as 32-bit integers in different byte orders
            for i in range(0, len(raw_bytes) - 3, 4):
                chunk = raw_bytes[i:i+4]
                # Little-endian
                le_val = int.from_bytes(chunk, byteorder='little')
                # Big-endian
                be_val = int.from_bytes(chunk, byteorder='big')
                
                # Convert back to bytes and try to decode
                for val in [le_val, be_val]:
                    try:
                        val_bytes = val.to_bytes(4, byteorder='big')
                        text = val_bytes.decode('utf-8', errors='ignore')
                        if 'cybernaut' in text.lower() or 'flag' in text.lower():
                            results.append(('byte_order', '32bit', text))
                    except:
                        pass
        except:
            pass
    
    return results

def analyze_packet_comprehensive(packet):
    """Comprehensive analysis of a single packet"""
    findings = []
    
    try:
        # Get all packet data as string
        packet_str = str(packet)
        
        # Look for Base64 patterns with different lengths
        # Start with shorter patterns to catch partial encodings
        b64_patterns = [
            r'[A-Za-z0-9+/]{4,}={0,2}',      # Standard Base64
            r'[A-Za-z0-9+/]{8,}={0,2}',      # Longer Base64
            r'[A-Za-z0-9+/]{16,}={0,2}',     # Even longer Base64
            r'[A-Za-z0-9+/]{32,}={0,2}',     # Very long Base64
            r'[A-Za-z0-9+/]{64,}={0,2}'      # Extremely long Base64
        ]
        
        for pattern in b64_patterns:
            b64_matches = re.findall(pattern, packet_str)
            
            for b64 in b64_matches:
                try:
                    # Decode to raw bytes (don't convert to string yet!)
                    decoded_bytes = base64.b64decode(b64)
                    
                    # Apply all decoding techniques to the raw bytes
                    decoding_results = try_all_decodings(decoded_bytes)
                    
                    for method, key, result in decoding_results:
                        findings.append(('base64_decoded', f'{method}_{key}', result, b64))
                        
                except Exception as e:
                    # If Base64 decode fails, try with padding
                    try:
                        # Add padding if needed
                        padding_needed = len(b64) % 4
                        if padding_needed:
                            padded_b64 = b64 + '=' * (4 - padding_needed)
                            decoded_bytes = base64.b64decode(padded_b64)
                            decoding_results = try_all_decodings(decoded_bytes)
                            
                            for method, key, result in decoding_results:
                                findings.append(('base64_padded', f'{method}_{key}', result, padded_b64))
                    except:
                        pass
        
        # Also look for hex strings that might contain Base64
        hex_pattern = re.compile(r'[0-9a-fA-F]{8,}')
        hex_matches = hex_pattern.findall(packet_str)
        
        for hex_str in hex_matches:
            try:
                # Convert hex to bytes
                hex_bytes = binascii.unhexlify(hex_str)
                
                # Look for Base64 patterns within the hex-decoded data
                hex_str_repr = hex_bytes.decode('ascii', errors='ignore')
                for pattern in b64_patterns:
                    b64_in_hex = re.findall(pattern, hex_str_repr)
                    for b64 in b64_in_hex:
                        try:
                            decoded_bytes = base64.b64decode(b64)
                            decoding_results = try_all_decodings(decoded_bytes)
                            
                            for method, key, result in decoding_results:
                                findings.append(('hex_then_base64', f'{method}_{key}', result, f'hex:{hex_str[:20]}... -> {b64}'))
                        except:
                            pass
            except:
                pass
                
    except Exception as e:
        pass
    
    return findings

def main():
    print("🔍 COMPREHENSIVE BASE64 HUNT")
    print("=" * 60)
    print("🎯 Looking for hidden messages encoded in Base64...")
    print("📝 This script will:")
    print("   - Extract ALL Base64 strings from the PCAP")
    print("   - Decode them to raw bytes")
    print("   - Apply multiple decoding techniques")
    print("   - Look for 'cybernaut' and 'flag' patterns")
    print()
    
    pcap_file = "2077_captured_output.pcap"
    
    try:
        cap = pyshark.FileCapture(pcap_file)
        
        all_findings = []
        packet_count = 0
        base64_count = 0
        
        print("📦 Analyzing packets for Base64 content...")
        for packet in cap:
            packet_count += 1
            findings = analyze_packet_comprehensive(packet)
            
            if findings:
                print(f"   Packet {packet_count}: Found {len(findings)} interesting items")
                base64_count += len([f for f in findings if 'base64' in f[0]])
            
            all_findings.extend(findings)
            
            # Show progress every 100 packets
            if packet_count % 100 == 0:
                print(f"   Processed {packet_count} packets...")
        
        cap.close()
        
        print(f"\n📊 ANALYSIS COMPLETE:")
        print(f"   Packets analyzed: {packet_count}")
        print(f"   Total findings: {len(all_findings)}")
        print(f"   Base64-related findings: {base64_count}")
        
        if all_findings:
            print(f"\n🎯 INTERESTING FINDINGS:")
            for i, (source, method, data, original) in enumerate(all_findings, 1):
                print(f"   {i}. Source: {source}")
                print(f"      Method: {method}")
                print(f"      Result: {repr(data)}")
                print(f"      Original: {repr(original[:100])}...")
                print()
        else:
            print(f"\n❌ No hidden messages found")
            print(f"💡 The PCAP might contain:")
            print(f"   - Steganography in packet payloads")
            print(f"   - Hidden files in packet data")
            print(f"   - Timing-based steganography")
            print(f"   - Other encoding schemes")
        
        # Summary of what we found
        if base64_count > 0:
            print(f"\n📝 BASE64 SUMMARY:")
            print(f"   Found {base64_count} Base64-related findings")
            print(f"   Applied multiple decoding techniques")
            print(f"   Check the results above for hidden messages")
        
    except Exception as e:
        print(f"❌ Error: {e}")
    
    print("\n✅ Comprehensive Base64 hunt complete!")

if __name__ == "__main__":
    main()
