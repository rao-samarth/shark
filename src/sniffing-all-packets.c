// c-shark B-1.2

// this is also B-1.2
// here we have to do only the first command from the main menu
// that is we have to make our shark sniff all packets on a given interface

#include "../include/basics.h"
#include "../include/libpcap.h"
#include "../include/device-discovery.h"
#include "../include/menu.h"
#include "../include/sniffing-all-packets.h"
#include "../include/packet-analysis.h"
#include "../include/packet-storage.h"

extern pcap_t *global_handle;

// let us first implement the get_interface_name function

char* get_interface_name(int index) {
    struct ifaddrs *ll_interfaces;
    if (getifaddrs(&ll_interfaces) == -1) {
        perror("getifaddrs");
        return NULL;
    }

    struct ifaddrs *temp = ll_interfaces;
    int i = 1; // Start from 1 to match the display indexing
    char *interface_name = NULL;
    
    // Iterate through the linked list to find interface at given index
    while (temp != NULL) {
        if (i == index) {
            interface_name = strdup(temp->ifa_name);  // Use strdup as specified
            break;
        }
        temp = temp->ifa_next;
        i++;
    }

    freeifaddrs(ll_interfaces);
    return interface_name;  // Returns NULL if index not found
}


void sniff_all_packets(int interface_number) {
    char *interface_name = get_interface_name(interface_number);
    if (!interface_name) {
        printf("[C-Shark] Error: Invalid interface number\n");
        return;
    }
    
    printf("[C-Shark] Interface '%s' selected.\n", interface_name);
    
    // Initialize packet storage for this session
    init_packet_storage();
    
    char errbuf[PCAP_ERRBUF_SIZE];
    global_handle = pcap_open_live(interface_name, BUFSIZ, 1, 1000, errbuf);
    
    if (global_handle == NULL) {
        printf("[C-Shark] Error opening interface %s: %s\n", interface_name, errbuf);
        free(interface_name);
        return;
    }
    
    printf("\n[C-Shark] Starting packet capture on '%s'\n", interface_name);
    printf("Press Ctrl+C to stop capturing and return to menu...\n\n");
    
    // Start packet capture
    pcap_loop(global_handle, 0, packet_handler, NULL);
    
    // Cleanup
    pcap_close(global_handle);
    global_handle = NULL;
    free(interface_name);
}

void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    (void)args;  // Suppress unused parameter warning
    static int packet_id = 0;
    packet_id++;
    
    // Store the packet
    store_packet(packet_id, header, packet);
    
    // Display the packet with full layer-by-layer analysis
    analyze_ethernet_header(packet, header->caplen, header);
}