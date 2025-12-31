

// Filtering functionality for packet sniffing
#ifndef PACKET_FILTERING_H
#define PACKET_FILTERING_H

#include "basics.h"
#include "libpcap.h"

// Filter types
typedef enum {
    FILTER_HTTP = 1,
    FILTER_HTTPS,
    FILTER_DNS,
    FILTER_ARP,
    FILTER_TCP,
    FILTER_UDP
} filter_type_t;

// Function declarations
void display_filter_menu();
int get_filter_choice();
void sniff_with_filters(int interface_number);
void filtered_packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet);
int should_display_packet(const u_char *packet, int packet_length, filter_type_t filter);

#endif // PACKET_FILTERING_H


