


// Packet filtering implementation
#include "../include/basics.h"
#include "../include/libpcap.h"
#include "../include/packet-filtering.h"
#include "../include/packet-analysis.h"
#include "../include/packet-storage.h"
#include "../include/device-discovery.h"
#include "../include/sniffing-all-packets.h"

static filter_type_t current_filter = 0;
extern pcap_t *global_handle;

void display_filter_menu() {
    printf("\n[C-Shark] Filter Selection Menu\n");
    printf("===============================\n");
    printf("1. HTTP (Port 80)\n");
    printf("2. HTTPS (Port 443)\n");
    printf("3. DNS (Port 53)\n");
    printf("4. ARP\n");
    printf("5. TCP\n");
    printf("6. UDP\n");
    printf("Select a filter (1-6): ");
}

int get_filter_choice() {
    int choice;
    display_filter_menu();
    scanf("%d", &choice);
    
    if (choice >= 1 && choice <= 6) {
        return choice;
    } else {
        printf("Invalid choice. Please select 1-6.\n");
        return get_filter_choice();
    }
}

void sniff_with_filters(int interface_number) {
    char *interface_name = get_interface_name(interface_number);
    if (!interface_name) {
        printf("[C-Shark] Error: Invalid interface number\n");
        return;
    }
    
    printf("[C-Shark] Interface '%s' selected.\n", interface_name);
    
    // Get filter choice
    int filter_choice = get_filter_choice();
    current_filter = (filter_type_t)filter_choice;
    
    // Initialize packet storage
    init_packet_storage();
    
    char errbuf[PCAP_ERRBUF_SIZE];
    global_handle = pcap_open_live(interface_name, BUFSIZ, 1, 1000, errbuf);
    
    if (global_handle == NULL) {
        printf("[C-Shark] Error opening interface %s: %s\n", interface_name, errbuf);
        free(interface_name);
        return;
    }
    
    const char *filter_names[] = {"", "HTTP", "HTTPS", "DNS", "ARP", "TCP", "UDP"};
    printf("\n[C-Shark] Starting filtered capture on '%s' (Filter: %s)\n", 
           interface_name, filter_names[filter_choice]);
    printf("Press Ctrl+C to stop capturing and return to menu...\n\n");
    
    // Start packet capture
    pcap_loop(global_handle, 0, filtered_packet_handler, NULL);
    
    // Cleanup
    pcap_close(global_handle);
    global_handle = NULL;
    free(interface_name);
}

void filtered_packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    (void)args;  // Suppress unused parameter warning
    static int packet_id = 0;
    
    // Check if packet matches filter
    if (should_display_packet(packet, header->caplen, current_filter)) {
        packet_id++;
        
        // Store the packet
        store_packet(packet_id, header, packet);
        
        // Display the packet with full analysis
        analyze_ethernet_header(packet, header->caplen, header);
    }
}

int should_display_packet(const u_char *packet, int packet_length, filter_type_t filter) {
    if ((size_t)packet_length < sizeof(struct ether_header)) {
        return 0;
    }
    
    struct ether_header *eth_header = (struct ether_header *)packet;
    u_int16_t ether_type = ntohs(eth_header->ether_type);
    
    switch (filter) {
        case FILTER_ARP:
            return (ether_type == ETHERTYPE_ARP);
            
        case FILTER_TCP:
        case FILTER_UDP:
        case FILTER_HTTP:
        case FILTER_HTTPS:
        case FILTER_DNS: {
            if (ether_type == ETHERTYPE_IP) {
                struct iphdr *ip_header = (struct iphdr *)(packet + sizeof(struct ether_header));
                
                if (filter == FILTER_TCP && ip_header->protocol == IPPROTO_TCP) {
                    return 1;
                } else if (filter == FILTER_UDP && ip_header->protocol == IPPROTO_UDP) {
                    return 1;
                } else if ((filter == FILTER_HTTP || filter == FILTER_HTTPS || filter == FILTER_DNS) &&
                          (ip_header->protocol == IPPROTO_TCP || ip_header->protocol == IPPROTO_UDP)) {
                    
                    // Check port numbers
                    int transport_offset = sizeof(struct ether_header) + (ip_header->ihl * 4);
                    
                    if (ip_header->protocol == IPPROTO_TCP) {
                        struct tcphdr *tcp_header = (struct tcphdr *)(packet + transport_offset);
                        u_int16_t src_port = ntohs(tcp_header->source);
                        u_int16_t dst_port = ntohs(tcp_header->dest);
                        
                        if (filter == FILTER_HTTP && (src_port == 80 || dst_port == 80)) {
                            return 1;
                        } else if (filter == FILTER_HTTPS && (src_port == 443 || dst_port == 443)) {
                            return 1;
                        } else if (filter == FILTER_DNS && (src_port == 53 || dst_port == 53)) {
                            return 1;
                        }
                    } else if (ip_header->protocol == IPPROTO_UDP) {
                        struct udphdr *udp_header = (struct udphdr *)(packet + transport_offset);
                        u_int16_t src_port = ntohs(udp_header->source);
                        u_int16_t dst_port = ntohs(udp_header->dest);
                        
                        if (filter == FILTER_DNS && (src_port == 53 || dst_port == 53)) {
                            return 1;
                        }
                    }
                }
            } else if (ether_type == ETHERTYPE_IPV6) {
                struct ip6_hdr *ipv6_header = (struct ip6_hdr *)(packet + sizeof(struct ether_header));
                
                if (filter == FILTER_TCP && ipv6_header->ip6_nxt == IPPROTO_TCP) {
                    return 1;
                } else if (filter == FILTER_UDP && ipv6_header->ip6_nxt == IPPROTO_UDP) {
                    return 1;
                } else if ((filter == FILTER_HTTP || filter == FILTER_HTTPS || filter == FILTER_DNS) &&
                          (ipv6_header->ip6_nxt == IPPROTO_TCP || ipv6_header->ip6_nxt == IPPROTO_UDP)) {
                    
                    // Check port numbers for IPv6
                    int transport_offset = sizeof(struct ether_header) + sizeof(struct ip6_hdr);
                    
                    if (ipv6_header->ip6_nxt == IPPROTO_TCP) {
                        struct tcphdr *tcp_header = (struct tcphdr *)(packet + transport_offset);
                        u_int16_t src_port = ntohs(tcp_header->source);
                        u_int16_t dst_port = ntohs(tcp_header->dest);
                        
                        if (filter == FILTER_HTTP && (src_port == 80 || dst_port == 80)) {
                            return 1;
                        } else if (filter == FILTER_HTTPS && (src_port == 443 || dst_port == 443)) {
                            return 1;
                        } else if (filter == FILTER_DNS && (src_port == 53 || dst_port == 53)) {
                            return 1;
                        }
                    } else if (ipv6_header->ip6_nxt == IPPROTO_UDP) {
                        struct udphdr *udp_header = (struct udphdr *)(packet + transport_offset);
                        u_int16_t src_port = ntohs(udp_header->source);
                        u_int16_t dst_port = ntohs(udp_header->dest);
                        
                        if (filter == FILTER_DNS && (src_port == 53 || dst_port == 53)) {
                            return 1;
                        }
                    }
                }
            }
            return 0;
        }
        
        default:
            return 0;
    }
}


