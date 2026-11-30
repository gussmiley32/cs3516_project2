================================================================================
CS 3516 - Project 2 (WireView): Code Audit Report
================================================================================
Team Members:
1. Gus Smiley
2. Donovan Kennedy

Rename this file to README.txt before submitting. Plain text only.
Line numbers always refer to the ORIGINAL starter wireview.cpp.

--------------------------------------------------------------------------------
PART 1: READ BEFORE YOU RUN (Checkpoint Deliverable)
--------------------------------------------------------------------------------
Cite the file and line numbers (or man page section) you read for each answer.

1. Memory ownership in pcap_loop():
   Read `man pcap_loop` and the pcap_handler typedef in /usr/include/pcap/pcap.h.
   Who allocates the `const u_char *packet` buffer passed to packet_callback?
   How long is that pointer guaranteed to stay valid? What would go wrong if
   the callback saved `packet` in a std::vector<const u_char *> and parsed the
   saved pointers after pcap_loop() returned?
   Answer: 
   
   libpcap allocates the buffer that's passed to packet_callback. This makes it
   so that you don't have to call free() on the buffer, since your application
   is doing the allocating. The pointer is only guaranteed to remain valid for 1
   run of callback. Since the data gets deleted by libpcap after callback
   returns, saving it in a vector will cause undefined behavior such as
   overwritten data and segfaults. I looked at the Linux manual page for
   pcap_loop and dispatch, and lines 330-331 in the pcap.h file for this answer.


2. Bitfields and byte order:
   Open /usr/include/netinet/ip.h and find struct ip. The fields ip_hl and ip_v
   are declared in two different orders inside an #if. Why? Does ip_hl need
   ntohs() before you use it? Does ip_len? Explain the difference.
   Answer:

   The fields ip_hl and ip_v are declared in two different orders to account for
   the endianness of the bytes being sent. Some times, the bytes are little
   endian, and ip_hl comes before ip_v. Other times, the bytes are big endian
   and ip_v comes first. ip_len needs ntohs() but not ip_hl, because ip_hl is
   only 4 bits (< 1 byte), while ip_len is 2 bytes, meaning the numbers are
   affected by endianness.

3. Predict, then run:
   BEFORE running anything, read packet_callback() and write down what you
   expect the starter to print under "--- IPv4 Senders ---" for
   project2-dns.pcap. Then run it. If the output differs from your prediction,
   explain exactly why.
   Prediction: It will print out the sender and receiver in the wrong order,
   due to the program not adjusting the endianness of kv first and second.
   Actual: It did not print anything under those fields.
   Explanation: packet_callback() did not call ntohs() on the ether_type,
   causing the program to misinterpret what was going on with the IPv4's

--------------------------------------------------------------------------------
PART 2: AUDIT LOG
--------------------------------------------------------------------------------
Copy the entry formats below as many times as you need. There is no fixed
number of entries. See "Evidence standard" in the handout: an entry without
evidence earns no credit.

[Defect]
- Line number(s):
- Trigger (capture file + frame number):
- Observation (program output or sanitizer report vs. Wireshark, with filter):
- Root cause (header path + struct/field, or man page):
- Fix applied, and output after the fix:

[Not a Defect]
- Line number(s):
- Why it looks suspicious:
- Evidence it is correct (capture file + frame number, program vs. Wireshark):
- Explanation:

Did not call ntohs() on ether_type (defect)
- Line number(s): 89
- Trigger: project2-dns.pcap, all frames
- Observation: did not show IPv4 senders or recipients
- Root cause: system and capture user different endianness
- Fix applied, and output after the fix: added ntohs(), printed out the IPv4 senders and recipients

Did not call ntohs() on ether_type (defect)
- Line number(s): 117
- Trigger: edge-arp.pcap, all frames
- Observation: no entries under ARP participants
- Root cause: system and capture user different endianness
- Fix applied, and output after the fix: added ntohs(), printed out the ARP participants

Misaligned memory access
- Line number(s): 91
- Trigger: edge-ipopts.pcap, caught with the sanitizer
- Observation: memory misalignment error with the ipv4 on the sanitizer report
- Root cause: address ended in 0x8e (14), which isn't divisible by 4, so there's a misalignment error
- Fix applied, and output after the fix:
// Verify that the Ethernet and minimum IPv4 headers exist.
if (pkthdr->caplen < sizeof(struct ether_header) + sizeof(struct ip)) {
   return;
}

// Copy IPv4 header into aligned local storage.
struct ip ip_hdr_storage;

std::memcpy(
   &ip_hdr_storage,
   packet + sizeof(struct ether_header),
   sizeof(struct ip)
);

const struct ip *ip_hdr = &ip_hdr_storage;

to replace the ip_hdr declaration that was already there. now the sanitizer report doesnt show the misalignment error

reading beyond captured packet buffer
- Line number(s): N/A (added code to fix it at line 159-161)
- Trigger: edge-snap34.pcap, all frames
- Observation: lots of errors on the sanitixer report
- Root cause: in the ARP section, the code did not check to make sure there was at least 42 bytes, the minimum # to read all of the ARP info
- Fix applied, and output after the fix:
if (pkthdr->caplen < 42) {
   return;
}

added to lines 159-161, and sanitixer report no longer gives errors

handle not being closed after the pcap_loop
- Line number(s): N/A (fix on line 259)
- Trigger: all of the edge pcaps
- Observation: all of the edge pcaps gave memory leak errors on their sanitizer report
- Root cause: pcap handle was only closed if a specific criteria was met
- Fix applied, and output after the fix:
pcap_close(handle);

added to line 259, sanitizer report no longer gives memory leak errors

ARP targets added under ARP participants
- Line number(s): 188
- Trigger: project2-other-network.pcap, all broadcast frames
- Observation: had 2 extra ARP participants, with MAC addresses 00:00... and ff:ff...
- Root cause: ARP destinations are not supposed to be counted as participants
- Fix applied, and output after the fix: deleted line 188, MAC addresses no longer appear,
  and program recognizes the correct number of ARP participants

--------------------------------------------------------------------------------
PART 3: WIRESHARK RECONCILIATION
--------------------------------------------------------------------------------
For each Wireshark value, give the display filter, tshark command or menu path
that produced it, so the grader can repeat it.

Metric                                   | Starter | Wireshark | Patched
-----------------------------------------+---------+-----------+--------
Total packets (project2-dns)             |    4    |     4     |    4
Duration, seconds (project2-dns)         | .076439 |  .076439  | .076439 
Distinct IPv4 senders (project2-dns)     |    0    |     2     |    2
Distinct UDP dst ports (project2-dns)    |    0    |     2     |    2
ARP participants (project2-arp-storm)    |    0    |     2     |    2
ARP participants (project2-other-network)|    0    |     55    |    55
Packets to UDP port 53 (edge-ipopts)     |    0    |     10    |    10
ARP participants (edge-arp)              |    0    |     6     |    6
Distinct UDP dst ports (edge-mixed)      |    0    |     3     |    3
Skipped packets (edge-snap34)            |   n/a   |     8     |    8
Skipped packets (edge-shortframes)       |   n/a   |     5     |    5

* Wireshark has no single "skipped" statistic. List the frame numbers you
  expect to be skipped and the reason for each (Capture Length vs. the headers
  that frame needs).

How each Wireshark value was obtained:
Total packets (project2-dns): tshark -r captures/project2-dns.pcap | wc -l
Duration, seconds (project2-dns): tshark -r captures/project2-dns.pcap -T fields -e frame.time_epoch | awk 'NR==1{first=$1} {last=$1} END{print last-first " seconds"}'
Distinct IPv4 senders (project2-dns): tshark -r captures/project2-dns.pcap -Y "ip" -T fields -e ip.src | sort -u
Distinct UDP dst ports (project2-dns): tshark -r captures/project2-dns.pcap -Y "udp" -T fields -e udp.dstport | sort -un
ARP participants (project2-arp-storm): tshark -r captures/project2-arp-storm.pcap -Y "arp" -T fields \-e arp.src.hw_mac -e arp.dst.hw_mac |tr '\t' '\n' | grep -v '^$' | sort -u | wc -l
ARP participants (project2-other-network): tshark -r captures/project2-other-network.pcap -Y "arp" -T fields \-e arp.src.hw_mac -e arp.dst.hw_mac |tr '\t' '\n' | grep -v '^$' | sort -u | wc -l
Packets to UDP port 53 (edge-ipopts): tshark -r captures/edge-ipopts.pcap -Y "udp.dstport == 53" | wc -l
ARP participants (edge-arp): tshark -r captures/edge-arp.pcap -Y "arp" -T fields \-e arp.src.hw_mac -e arp.dst.hw_mac |tr '\t' '\n' | grep -v '^$' | sort -u | wc -l
Distinct UDP dst ports (edge-mixed): tshark -r captures/edge-mixed.pcap -Y "ip && udp" -T fields -e udp.dstport | sort -un
Skipped packets (edge-snap34): All, packets were cut off during capture
Skipped packets (edge-shortframes): 2, 3, 5, 8, 10, packets were cut off during capture

--------------------------------------------------------------------------------
PART 4: BYTES TO FIELDS
--------------------------------------------------------------------------------
(a) One UDP packet from project2-dns.pcap. Frame number: 3
    Paste the hex dump, then label by byte offset: the three Ethernet fields,
    the IPv4 version/IHL byte (show the header-length calculation), protocol,
    source and destination addresses, and the UDP source and destination ports
    in hex and in decimal.
    0000   00 14 bf 37 97 cd 00 16 6f 42 56 07 08 00 45 00
    0010   00 49 e8 53 40 00 40 11 32 ee c0 a8 01 66 4a 80
    0020   12 d4 05 27 00 35 00 35 3a cb 79 83 01 00 00 01
    0030   00 00 00 00 00 00 03 31 30 34 03 31 36 31 03 32
    0040   33 33 02 36 34 07 69 6e 2d 61 64 64 72 04 61 72
    0050   70 61 00 00 0c 00 01
    0x00-0x05: Destination MAC (00:14:bf:37:97:cd)
    0x06-0x0B: Source MAC (00:16:6f:42:56:07)
    0x0C-0x0D: Type (IPv4)
    0x0E: IPv4 Version/IHL (Version 4, Length 20 [5 * 4])
    0x17: Protocol (UDP)
    0x1A-0x1D: Source IP (192.168.1.102)
    0x1E-0x21: Destination IP (74.128.18.212)
    0x22-0x23: Source UDP Port (0x0527, 1319)
    0x24-0x25: Destination UDP Port (0x0035, 53)



(b) One ARP packet from project2-arp-storm.pcap. Frame number: 10
    Paste the hex dump, then label by byte offset all nine ARP fields: hardware
    type, protocol type, hardware size, protocol size, opcode, sender MAC,
    sender IP, target MAC, target IP.
    0000   ff ff ff ff ff ff 00 07 0d af f4 54 08 06 00 01
    0010   08 00 06 04 00 01 00 07 0d af f4 54 18 a6 ac 01
    0020   00 00 00 00 00 00 18 a6 ad a8 01 01 04 00 00 00
    0030   00 02 01 00 03 02 00 00 05 01 03 01
    0x0D-0x0E: Hardware Type (Ethernet)
    0x0F-0x11: Protocol Type (IPv4)
    0x12: Hardware Size (6)
    0x13: Protocol Size (4)
    0x14-0x15: Opcode (request)
    0x16-0x1B: Sender MAC (00:07:0d:af:f4:54)
    0x1C-0x1F: Send IP (24.166.172.1)
    0x20-0x25: Target MAC (00:00:00:00:00:00)
    0x26-0x29: Target IP (24.166.173.168)




--------------------------------------------------------------------------------
PART 5: EXTENSION
--------------------------------------------------------------------------------
Describe in 3-5 sentences how your skipped-packet counter decides that a packet
is truncated or malformed, and which checks happen in which order.

Our program checks to make sure a minimum number of bits are present in the
packet to detect abberations. First, our it checks if the caplen is < the len,
which indicates a TCP truncated frame. Then, its behavior changes whether the
packet is IPv4 or ARP. For IPv4 packets, it checks that the minimum Ethernet and
IPv4 headers exist, the IP value is 4, the header length is at least 20 bits,
the complete IP header exists, and that the UDP header is in the correct spot.

--------------------------------------------------------------------------------
AI USE DISCLOSURE
--------------------------------------------------------------------------------
Tools used (or "none"): ChatGPT
What you used them for: Explaining what different errors from the sanitizer
reports meant, writing code to fix those errors, giving different Wireshark
commands for the reconciliation.
One case where a tool was wrong, or where you overruled it, and how you knew: It
wanted to change the way we constructed our eth headers, but I knew this was
unnecessary because we were not getting any errors with the eth headers.