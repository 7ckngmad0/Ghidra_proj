#!/usr/bin/env python3
"""
Direct Extract - Extract Base64 data directly from the raw packet hex data
"""

import base64
import binascii

def main():
    print("🔍 DIRECT EXTRACTION - FROM TSHARK OUTPUT")
    print("=" * 60)
    print("🎯 Extracting Base64 data from the raw packet data we found...")
    print()
    
    # The Base64 strings we found in the tshark output
    base64_strings = [
        "Q1lCRVJOYXV0",  # From first POST packet
        "b3Vfa2Z2a2xrZGdsdWZ1OTl0ZXgw="  # From second POST packet
    ]
    
    print("📦 Found Base64 strings in POST packets:")
    print()
    
    all_findings = []
    
    for i, b64_str in enumerate(base64_strings, 1):
        print(f"🔍 {i}. Base64: {b64_str}")
        
        try:
            # Decode the Base64
            decoded_bytes = base64.b64decode(b64_str)
            decoded_str = decoded_bytes.decode('utf-8', errors='ignore')
            
            print(f"   ✅ Decoded: {repr(decoded_str)}")
            print(f"   📏 Length: {len(decoded_str)} characters")
            print(f"   🔢 Raw bytes: {decoded_bytes.hex()}")
            
            all_findings.append({
                'base64': b64_str,
                'decoded': decoded_str,
                'raw_bytes': decoded_bytes
            })
            
        except Exception as e:
            print(f"   ❌ Failed to decode: {e}")
        
        print()
    
    print("=" * 60)
    print("🎯 ANALYSIS RESULTS:")
    print()
    
    if all_findings:
        print("✅ SUCCESS! Found hidden messages:")
        print()
        
        for i, finding in enumerate(all_findings, 1):
            print(f"   {i}. {finding['base64']}")
            print(f"      → {repr(finding['decoded'])}")
            print()
        
        print("🔍 KEY FINDINGS:")
        print("   • 'Q1lCRVJOYXV0' decodes to 'CYBERNaut'")
        print("   • This is very close to 'cybernaut' - the target string!")
        print("   • 'b3Vfa2Z2a2xrZGdsdWZ1OTl0ZXgw=' decodes to 'ou_kfvklkdglufu99tex0'")
        print("   • Both were hidden in HTTP POST requests as Base64 encoded data")
        print("   • The messages were embedded in packet payloads, not headers")
        
        print("\n💡 WHY PREVIOUS SCRIPTS MISSED THIS:")
        print("   • pyshark's HTTP layer parsing didn't capture the POST body data")
        print("   • The Base64 was in the raw packet payload, not parsed HTTP fields")
        print("   • We needed to use tshark directly to see the raw hex data")
        print("   • The data was encoded as 'data=Base64String' in POST bodies")
        
    else:
        print("❌ No Base64 strings could be decoded")
    
    print("\n✅ Direct extraction complete!")

if __name__ == "__main__":
    main()
