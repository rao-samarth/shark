

// Packet storage implementation
#include "../include/basics.h"
#include "../include/libpcap.h"
#include "../include/packet-storage.h"
#include "../include/packet-analysis.h"

// Global storage variables
stored_packet_t *stored_packets = NULL;
int packet_count = 0;

void init_packet_storage() {
    // Free any existing storage first
    free_packet_storage();
    
    // Allocate memory for packet storage
    stored_packets = malloc(MAX_PACKETS * sizeof(stored_packet_t));
    if (!stored_packets) {
        fprintf(stderr, "Failed to allocate memory for packet storage\n");
        exit(EXIT_FAILURE);
    }
    packet_count = 0;
    printf("[C-Shark] Packet storage initialized (max %d packets)\n", MAX_PACKETS);
}

void free_packet_storage() {
    if (stored_packets) {
        // Free individual packet data
        for (int i = 0; i < packet_count; i++) {
            if (stored_packets[i].packet_data) {
                free(stored_packets[i].packet_data);
            }
        }
        // Free the storage array
        free(stored_packets);
        stored_packets = NULL;
    }
    packet_count = 0;
}

void store_packet(int id, const struct pcap_pkthdr *header, const u_char *packet) {
    if (packet_count >= MAX_PACKETS) {
        printf("[C-Shark] Warning: Maximum packet storage reached, overwriting oldest packet\n");
        // Free the oldest packet data
        if (stored_packets[0].packet_data) {
            free(stored_packets[0].packet_data);
        }
        // Shift all packets down
        for (int i = 1; i < MAX_PACKETS; i++) {
            stored_packets[i-1] = stored_packets[i];
        }
        packet_count = MAX_PACKETS - 1;
    }
    
    // Store the new packet
    stored_packets[packet_count].packet_id = id;
    stored_packets[packet_count].timestamp = header->ts;
    stored_packets[packet_count].length = header->len;
    stored_packets[packet_count].caplen = header->caplen;
    
    // Allocate and copy packet data
    stored_packets[packet_count].packet_data = malloc(header->caplen);
    if (stored_packets[packet_count].packet_data) {
        memcpy(stored_packets[packet_count].packet_data, packet, header->caplen);
    }
    
    packet_count++;
}

void display_stored_packets_summary() {
    if (packet_count == 0) {
        printf("[C-Shark] No packets stored in the last session.\n");
        printf("Run a sniffing session first to capture some packets!\n");
        return;
    }
    
    printf("\n=== Last Session Summary (%d packets) ===\n", packet_count);
    printf("%-8s %-20s %-10s %-15s %-15s\n", "ID", "Timestamp", "Length", "Src", "Dst");
    printf("------------------------------------------------------------------------\n");
    
    for (int i = 0; i < packet_count; i++) {
        struct ether_header *eth_header = (struct ether_header *)stored_packets[i].packet_data;
        char timestamp_str[32];
        
        // Format timestamp
        strftime(timestamp_str, sizeof(timestamp_str), "%H:%M:%S", 
                localtime(&stored_packets[i].timestamp.tv_sec));
        snprintf(timestamp_str + strlen(timestamp_str), 
                sizeof(timestamp_str) - strlen(timestamp_str), 
                ".%06ld", stored_packets[i].timestamp.tv_usec);
        
        // Basic source/dest info (MAC addresses)
        char src_mac[18], dst_mac[18];
        snprintf(src_mac, sizeof(src_mac), "%02X:%02X:%02X:%02X:%02X:%02X",
                eth_header->ether_shost[0], eth_header->ether_shost[1],
                eth_header->ether_shost[2], eth_header->ether_shost[3],
                eth_header->ether_shost[4], eth_header->ether_shost[5]);
        
        snprintf(dst_mac, sizeof(dst_mac), "%02X:%02X:%02X:%02X:%02X:%02X",
                eth_header->ether_dhost[0], eth_header->ether_dhost[1],
                eth_header->ether_dhost[2], eth_header->ether_dhost[3],
                eth_header->ether_dhost[4], eth_header->ether_dhost[5]);
        
        printf("%-8d %-20s %-10u %-15.15s %-15.15s\n", 
               stored_packets[i].packet_id,
               timestamp_str,
               stored_packets[i].length,
               src_mac,
               dst_mac);
    }
    
    printf("\nEnter a Packet ID to inspect in detail (or 0 to go back): ");
}

void inspect_packet_detailed(int packet_id) {
    // Find the packet with the given ID
    int found_index = -1;
    for (int i = 0; i < packet_count; i++) {
        if (stored_packets[i].packet_id == packet_id) {
            found_index = i;
            break;
        }
    }
    
    if (found_index == -1) {
        printf("[C-Shark] Packet ID %d not found in the last session.\n", packet_id);
        return;
    }
    
    stored_packet_t *pkt = &stored_packets[found_index];
    
    printf("\n===============================================\n");
    printf("DETAILED PACKET INSPECTION - Packet ID #%d\n", packet_id);
    printf("===============================================\n");
    
    // Format and display timestamp
    char timestamp_str[64];
    strftime(timestamp_str, sizeof(timestamp_str), "%Y-%m-%d %H:%M:%S", 
            localtime(&pkt->timestamp.tv_sec));
    printf("Timestamp: %s.%06ld\n", timestamp_str, pkt->timestamp.tv_usec);
    printf("Total Length: %u bytes | Captured Length: %u bytes\n\n", 
           pkt->length, pkt->caplen);
    
    // Perform detailed layer-by-layer analysis
    struct pcap_pkthdr fake_header;
    fake_header.ts = pkt->timestamp;
    fake_header.caplen = pkt->caplen;
    fake_header.len = pkt->length;
    
    analyze_ethernet_header(pkt->packet_data, pkt->caplen, &fake_header);
    
    // Display full packet hex dump
    printf("\nFULL PACKET HEX DUMP:\n");
    printf("---------------------\n");
    print_hex_dump(pkt->packet_data, pkt->caplen);
    
    printf("\n===============================================\n");
}


