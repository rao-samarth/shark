

// Layer-by-layer packet analysis functionality
#ifndef PACKET_ANALYSIS_H
#define PACKET_ANALYSIS_H

#include "basics.h"
#include "libpcap.h"

// Function declarations for packet analysis
void analyze_ethernet_header(const u_char *packet, int packet_length, const struct pcap_pkthdr *header);
void analyze_ip_header(const u_char *packet, int ethernet_header_length);
void analyze_ipv6_header(const u_char *packet, int ethernet_header_length);
void analyze_arp_header(const u_char *packet, int ethernet_header_length);
void analyze_tcp_header(const u_char *packet, int ip_header_length, int is_ipv6, int total_packet_length);
void analyze_udp_header(const u_char *packet, int ip_header_length, int is_ipv6);
void analyze_payload(const u_char *packet, int payload_start, int payload_length, int src_port, int dst_port);

// Utility functions
const char* get_port_name(int port);
void print_hex_dump(const u_char *data, int length);
const char* get_tcp_flags_string(u_int8_t flags);

#endif // PACKET_ANALYSIS_H


