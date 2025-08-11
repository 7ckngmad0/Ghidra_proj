import pyshark
import re
import base64

pcap_file = "2077_captured_output.pcap"

cap = pyshark.FileCapture(pcap_file)

flag_pattern = re.compile(r'FLAG\{[^}]+\}', re.IGNORECASE)
b64_pattern = re.compile(r'[A-Za-z0-9+/]{8,}={0,2}')

# Track findings
all_b64_findings = []
potential_flags = []
interesting_text = []

print("🔍 Analyzing PCAP file for hidden flags and interesting data...")
print("=" * 60)

packet_count = 0
for pkt in cap:
    packet_count += 1
    try:
        raw_str = str(pkt)
        
        # Check for direct flags
        if flag_pattern.search(raw_str):
            flag = flag_pattern.search(raw_str).group(0)
            print(f"🎯 [DIRECT FLAG FOUND] {flag}")
            potential_flags.append(flag)

        # Analyze Base64 candidates
        for b64_match in b64_pattern.findall(raw_str):
            try:
                decoded = base64.b64decode(b64_match).decode(errors="ignore")
                all_b64_findings.append((b64_match, decoded))
                
                # Check if decoded contains a flag
                if flag_pattern.search(decoded):
                    flag = flag_pattern.search(decoded).group(0)
                    print(f"🎯 [FLAG in Base64] {flag}")
                    print(f"   Base64: {b64_match}")
                    potential_flags.append(flag)
                
                # Look for interesting text patterns
                elif len(decoded) > 2 and re.search(r'[a-zA-Z]{3,}', decoded):
                    # Check if it's not just common network text
                    decoded_lower = decoded.lower()
                    common_words = ['ethernet', 'hardware', 'protocol', 'layer', 'globally', 'administered']
                    is_common = any(word in decoded_lower for word in common_words)
                    
                    if not is_common:
                        interesting_text.append(decoded)
                
            except Exception as e:
                # Skip invalid Base64
                pass
                
    except Exception as e:
        pass

cap.close()

print("=" * 60)
print("📊 ANALYSIS SUMMARY:")
print(f"📦 Total packets analyzed: {packet_count}")
print(f"🔍 Total Base64 strings found: {len(all_b64_findings)}")
print(f"🎯 Potential flags found: {len(potential_flags)}")
print(f"📝 Interesting text candidates: {len(interesting_text)}")

if potential_flags:
    print("\n🏆 FLAGS FOUND:")
    for flag in set(potential_flags):
        print(f"   {flag}")
else:
    print("\n❌ No flags found in direct text or Base64")

# DEEP ANALYSIS SECTION
print("\n🔬 DEEP ANALYSIS:")
print("=" * 40)

# Look for patterns in the interesting text
unique_text = list(set(interesting_text))
if unique_text:
    print(f"📝 Analyzing {len(unique_text)} unique text candidates:")
    
    # Try different analysis approaches
    for i, text in enumerate(unique_text[:20], 1):
        print(f"\n   {i}. Text: {repr(text)}")
        print(f"      Length: {len(text)} chars")
        print(f"      Hex: {text.encode('latin1').hex() if len(text) > 0 else 'N/A'}")
        
        # Look for printable ASCII
        printable_chars = sum(1 for c in text if 32 <= ord(c) <= 126)
        print(f"      Printable ASCII: {printable_chars}/{len(text)}")
        
        # Check for potential XOR patterns with more keys
        if len(text) > 1:
            print(f"      🔍 XOR Analysis:")
            # Try XOR with common CTF keys and patterns
            xor_keys = [0x13, 0x37, 0x42, 0x69, 0x7F, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F]
            for key in xor_keys:
                try:
                    xor_result = ''.join(chr(ord(c) ^ key) for c in text)
                    if 'FLAG' in xor_result or 'flag' in xor_result:
                        print(f"         🎯 XOR 0x{key:02X}: {repr(xor_result)}")
                    elif re.search(r'[a-zA-Z]{4,}', xor_result) and any(c.isalpha() for c in xor_result):
                        print(f"         🔍 XOR 0x{key:02X}: {repr(xor_result)}")
                except:
                    pass

# Analyze all Base64 findings for patterns
print(f"\n🔍 COMPREHENSIVE BASE64 ANALYSIS:")
print("=" * 40)

if all_b64_findings:
    # Group by decoded length
    length_groups = {}
    for b64, decoded in all_b64_findings:
        length = len(decoded)
        if length not in length_groups:
            length_groups[length] = []
        length_groups[length].append((b64, decoded))
    
    print(f"📊 Grouped by decoded length:")
    for length in sorted(length_groups.keys()):
        group = length_groups[length]
        print(f"   Length {length}: {len(group)} strings")
        
        # Show unique decoded values for this length
        unique_decoded = list(set(decoded for _, decoded in group))
        for decoded in unique_decoded[:3]:  # Show first 3 unique
            print(f"     - {repr(decoded)}")
        if len(unique_decoded) > 3:
            print(f"     ... and {len(unique_decoded) - 3} more")

print("\n✅ Analysis complete!")