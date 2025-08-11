#!/usr/bin/env python3
"""
Hex Data Analyzer - Looking for hidden messages in packet hex data
"""

import binascii
import re

def analyze_hex_data(hex_string):
    """Analyze hex data for hidden messages"""
    findings = []
    
    try:
        # Convert hex to bytes
        data = binascii.unhexlify(hex_string)
        
        # Try to decode as text
        try:
            text = data.decode('utf-8', errors='ignore')
            if 'cybernaut' in text.lower():
                findings.append(('utf8', text))
        except:
            pass
        
        # Try to decode as ASCII
        try:
            text = data.decode('ascii', errors='ignore')
            if 'cybernaut' in text.lower():
                findings.append(('ascii', text))
        except:
            pass
        
        # Look for patterns in the hex itself
        if 'cybernaut' in hex_string.lower():
            findings.append(('hex_pattern', hex_string))
        
        # Try XOR with different keys
        for key in range(256):
            try:
                xor_result = bytes(b ^ key for b in data)
                decoded = xor_result.decode('utf-8', errors='ignore')
                if 'cybernaut' in decoded.lower():
                    findings.append(('xor', f'key_0x{key:02x}', decoded))
            except:
                pass
        
        # Try bit shifting
        for shift in range(1, 8):
            try:
                shifted = bytes((b << shift) & 0xFF for b in data)
                decoded = shifted.decode('utf-8', errors='ignore')
                if 'cybernaut' in decoded.lower():
                    findings.append(('left_shift', shift, decoded))
            except:
                pass
            
            try:
                shifted = bytes((b >> shift) & 0xFF for b in data)
                decoded = shifted.decode('utf-8', errors='ignore')
                if 'cybernaut' in decoded.lower():
                    findings.append(('right_shift', shift, decoded))
            except:
                pass
        
        # Look for repeating patterns
        if len(data) > 4:
            for pattern_len in range(2, min(8, len(data)//2)):
                pattern = data[:pattern_len]
                if data.count(pattern) > 1:
                    findings.append(('repeating_pattern', f'length_{pattern_len}', pattern.hex()))
        
    except Exception as e:
        pass
    
    return findings

def main():
    print("🔍 HEX DATA ANALYZER - HUNTING FOR HIDDEN MESSAGES")
    print("=" * 60)
    
    # Extract hex data from the tshark output
    hex_data_samples = [
        "0164c0a8010145ff00a10026557dd10d8856a5e0d10084b89a7dc51aa3b69e56c63f3fe10d33a7007828b6ad",
        "0164c0a80101eeb300a1001f44f378bf6e343f8aa1eaad8c4df5370ff167762896cef2585c",
        "0164c0a8010150ec007b002202e53710549da06307c3c82c432e52e57c5ba8c393c5afe8f38d3938",
        "0164c0a801017ae701f4002e0e0d85ba228070fc78108d0a648110474caf4ca22f3257d64ebe6bba7658fb83a799559e3c01d7f0"
    ]
    
    print(f"📦 Analyzing {len(hex_data_samples)} hex data samples...")
    print()
    
    all_findings = []
    
    for i, hex_data in enumerate(hex_data_samples, 1):
        print(f"🔍 Sample {i}: {hex_data[:32]}...")
        
        findings = analyze_hex_data(hex_data)
        all_findings.extend(findings)
        
        if findings:
            print(f"   ⭐ Found {len(findings)} interesting items!")
            for method, key, result in findings:
                print(f"      {method}: {key} -> {repr(result)}")
        else:
            print(f"   No obvious hidden messages found")
        
        print()
    
    print("=" * 60)
    print("📊 ANALYSIS COMPLETE:")
    print(f"   Total findings: {len(all_findings)}")
    
    if all_findings:
        print(f"\n🎯 INTERESTING FINDINGS:")
        for i, (method, key, result) in enumerate(all_findings, 1):
            print(f"   {i}. Method: {method}, Key: {key}")
            print(f"      Result: {repr(result)}")
            print()
    else:
        print(f"\n💡 No hidden messages found in hex data")
        print(f"   The message might be:")
        print(f"   - Encoded in packet timing")
        print(f"   - Hidden in packet headers")
        print(f"   - Using a custom encoding scheme")
        print(f"   - Spread across multiple packets")
    
    print("\n✅ Hex analysis complete!")

if __name__ == "__main__":
    main()
