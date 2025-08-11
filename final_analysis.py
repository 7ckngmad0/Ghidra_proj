#!/usr/bin/env python3
"""
Final PCAP Analysis - Focused on finding hidden flags
"""

import base64
import re

def try_xor_decoding(data, keys):
    """Try XOR decoding with multiple keys"""
    results = []
    for key in keys:
        try:
            decoded = ''.join(chr(ord(c) ^ key) for c in data)
            results.append((key, decoded))
        except:
            pass
    return results

def try_bit_manipulation(data):
    """Try various bit manipulation techniques"""
    results = []
    
    # Try bit shifting
    for shift in range(1, 8):
        try:
            shifted = ''.join(chr((ord(c) << shift) & 0xFF) for c in data)
            results.append(('left_shift_' + str(shift), shifted))
        except:
            pass
        
        try:
            shifted = ''.join(chr((ord(c) >> shift) & 0xFF) for c in data)
            results.append(('right_shift_' + str(shift), shifted))
        except:
            pass
    
    # Try bit flipping
    try:
        flipped = ''.join(chr(ord(c) ^ 0xFF) for c in data)
        results.append(('bit_flip', flipped))
    except:
        pass
    
    return results

def analyze_candidate(b64_string, decoded_data):
    """Analyze a single Base64 candidate thoroughly"""
    print(f"\n🔍 Analyzing: {b64_string}")
    print(f"   Decoded: {repr(decoded_data)}")
    print(f"   Length: {len(decoded_data)} chars")
    
    # Safe hex conversion that handles Unicode
    try:
        hex_repr = ''.join(f'{ord(c):02x}' for c in decoded_data)
        print(f"   Hex: {hex_repr}")
    except:
        print(f"   Hex: [Cannot convert to hex]")
    
    # Check for direct flag
    flag_pattern = re.compile(r'FLAG\{[^}]+\}', re.IGNORECASE)
    if flag_pattern.search(decoded_data):
        print(f"   🎯 DIRECT FLAG FOUND: {flag_pattern.search(decoded_data).group(0)}")
        return True
    
    # Try XOR with common CTF keys
    print("   🔍 Trying XOR decoding...")
    xor_keys = [0x13, 0x37, 0x42, 0x69, 0x7F, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F]
    xor_results = try_xor_decoding(decoded_data, xor_keys)
    
    for key, result in xor_results:
        if 'FLAG' in result or 'flag' in result:
            print(f"      🎯 XOR 0x{key:02X}: {repr(result)}")
            return True
        elif re.search(r'[a-zA-Z]{4,}', result) and any(c.isalpha() for c in result):
            print(f"      🔍 XOR 0x{key:02X}: {repr(result)}")
    
    # Try bit manipulation
    print("   🔍 Trying bit manipulation...")
    bit_results = try_bit_manipulation(decoded_data)
    
    for method, result in bit_results:
        if 'FLAG' in result or 'flag' in result:
            print(f"      🎯 {method}: {repr(result)}")
            return True
        elif re.search(r'[a-zA-Z]{4,}', result) and any(c.isalpha() for c in result):
            print(f"      🔍 {method}: {repr(result)}")
    
    return False

def main():
    print("🎯 FINAL PCAP ANALYSIS - HUNTING FOR HIDDEN FLAGS")
    print("=" * 60)
    
    # The most promising candidates from our analysis
    candidates = [
        ("33mLayer", "yk'"),
        ("administered", "i٢+-z"),
        ("Globally", "\x1aZ\x1bjYr"),
        ("Hardware", "\x1d"),
        ("Ethernet", "\x12^w"),
        ("Protocol", ">-%")
    ]
    
    print(f"📋 Analyzing {len(candidates)} promising candidates...")
    
    flags_found = []
    
    for b64, decoded in candidates:
        if analyze_candidate(b64, decoded):
            flags_found.append((b64, decoded))
    
    print("\n" + "=" * 60)
    print("📊 FINAL RESULTS:")
    
    if flags_found:
        print("🏆 FLAGS FOUND:")
        for b64, decoded in flags_found:
            print(f"   Base64: {b64}")
            print(f"   Decoded: {repr(decoded)}")
    else:
        print("❌ No flags found in this analysis")
        print("\n💡 Suggestions for further investigation:")
        print("   1. Check if the PCAP contains other file types")
        print("   2. Look for steganography in packet payloads")
        print("   3. Analyze packet timing and sequence")
        print("   4. Check for other encoding schemes (ROT13, Caesar, etc.)")
    
    print("\n✅ Analysis complete!")

if __name__ == "__main__":
    main()
