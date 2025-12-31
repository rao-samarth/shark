


// Packet storage functionality for session management
#ifndef PACKET_STORAGE_H
#define PACKET_STORAGE_H

#include "basics.h"
#include "libpcap.h"

#define MAX_PACKETS 10000

// Structure to store packet information
typedef struct {
    int packet_id;
    struct timeval timestamp;
    u_int32_t length;
    u_int32_t caplen;
    u_char *packet_data;
} stored_packet_t;

// Global storage for packets from last session
extern stored_packet_t *stored_packets;
extern int packet_count;

// Function declarations
void init_packet_storage();
void free_packet_storage();
void store_packet(int id, const struct pcap_pkthdr *header, const u_char *packet);
void display_stored_packets_summary();
void inspect_packet_detailed(int packet_id);

#endif // PACKET_STORAGE_H


