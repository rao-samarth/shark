


// Layer-by-layer packet analysis implementation
#include "../include/basics.h"
#include "../include/libpcap.h"
#include "../include/packet-analysis.h"
#include <sys/time.h>

static int current_packet_id = 0;

const char* get_port_name(int port) {
    switch (port) {
        case 20: return "FTP-DATA";
        case 21: return "FTP";
        case 22: return "SSH";
        case 23: return "TELNET";
        case 25: return "SMTP";
        case 53: return "DNS";
        case 67: return "DHCP-SERVER";
        case 68: return "DHCP-CLIENT";
        case 80: return "HTTP";
        case 110: return "POP3";
        case 143: return "IMAP";
        case 443: return "HTTPS";
        case 993: return "IMAPS";
        case 995: return "POP3S";
        default: return NULL;
    }
}

const char* get_tcp_flags_string(u_int8_t flags) {
    static char flag_str[64];
    flag_str[0] = '\0';
    
    int first = 1;
    if (flags & 0x01) { // FIN
        strcat(flag_str, first ? "FIN" : ",FIN");
        first = 0;
    }
    if (flags & 0x02) { // SYN
        strcat(flag_str, first ? "SYN" : ",SYN");
        first = 0;
    }
    if (flags & 0x04) { // RST
        strcat(flag_str, first ? "RST" : ",RST");
        first = 0;
    }
    if (flags & 0x08) { // PSH
        strcat(flag_str, first ? "PSH" : ",PSH");
        first = 0;
    }
    if (flags & 0x10) { // ACK
        strcat(flag_str, first ? "ACK" : ",ACK");
        first = 0;
    }
    if (flags & 0x20) { // URG
        strcat(flag_str, first ? "URG" : ",URG");
        first = 0;
    }
    
    return flag_str;
}

void print_hex_dump(const u_char *data, int length) {
    int i, j;
    for (i = 0; i < length; i += 16) {
        // Print hex values
        for (j = 0; j < 16 && i + j < length; j++) {
            printf("%02X ", data[i + j]);
        }
        
        // Pad with spaces if necessary
        for (; j < 16; j++) {
            printf("   ");
        }
        
        // Print ASCII representation
        for (j = 0; j < 16 && i + j < length; j++) {
            char c = data[i + j];
            printf("%c", (c >= 32 && c <= 126) ? c : '.');
        }
        printf("\n");
    }
}

void analyze_ethernet_header(const u_char *packet, int packet_length, const struct pcap_pkthdr *header) {
    if ((size_t)packet_length < sizeof(struct ether_header)) {
        printf("Packet too small for Ethernet header\n");
        return;
    }
    
    current_packet_id++;
    struct ether_header *eth_header = (struct ether_header *)packet;
    
    printf("-----------------------------------------\n");
    printf("Packet #%d | Timestamp: %ld.%06ld | Length: %d bytes\n", 
           current_packet_id, header->ts.tv_sec, header->ts.tv_usec, packet_length);
    
    // Display MAC addresses
    printf("L2 (Ethernet): Dst MAC: %02X:%02X:%02X:%02X:%02X:%02X | ", 
           eth_header->ether_dhost[0], eth_header->ether_dhost[1],
           eth_header->ether_dhost[2], eth_header->ether_dhost[3],
           eth_header->ether_dhost[4], eth_header->ether_dhost[5]);
    
    printf("Src MAC: %02X:%02X:%02X:%02X:%02X:%02X |\n",
           eth_header->ether_shost[0], eth_header->ether_shost[1],
           eth_header->ether_shost[2], eth_header->ether_shost[3],
           eth_header->ether_shost[4], eth_header->ether_shost[5]);
    
    u_int16_t ether_type = ntohs(eth_header->ether_type);
    
    // Determine and display EtherType
    switch (ether_type) {
        case ETHERTYPE_IP:
            printf("EtherType: IPv4 (0x%04X)\n", ether_type);
            analyze_ip_header(packet, sizeof(struct ether_header));
            break;
        case ETHERTYPE_IPV6:
            printf("EtherType: IPv6 (0x%04X)\n", ether_type);
            analyze_ipv6_header(packet, sizeof(struct ether_header));
            break;
        case ETHERTYPE_ARP:
            printf("EtherType: ARP (0x%04X)\n", ether_type);
            analyze_arp_header(packet, sizeof(struct ether_header));
            break;
        default:
            printf("EtherType: Unknown (0x%04X)\n", ether_type);
            break;
    }
}

void analyze_ip_header(const u_char *packet, int ethernet_header_length) {
    struct iphdr *ip_header = (struct iphdr *)(packet + ethernet_header_length);
    
    char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip_header->saddr, src_ip, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &ip_header->daddr, dst_ip, INET_ADDRSTRLEN);
    
    printf("L3 (IPv4): Src IP: %s | Dst IP: %s | ", src_ip, dst_ip);
    
    // Determine protocol
    const char *protocol_name;
    switch (ip_header->protocol) {
        case IPPROTO_TCP:
            protocol_name = "TCP";
            break;
        case IPPROTO_UDP:
            protocol_name = "UDP";
            break;
        case IPPROTO_ICMP:
            protocol_name = "ICMP";
            break;
        default:
            protocol_name = "Unknown";
            break;
    }
    
    printf("Protocol: %s (%d) |\n", protocol_name, ip_header->protocol);
    printf("TTL: %d\n", ip_header->ttl);
    printf("ID: 0x%04X | Total Length: %d | Header Length: %d bytes\n",
           ntohs(ip_header->id), ntohs(ip_header->tot_len), ip_header->ihl * 4);
    
    // Analyze transport layer
    int ip_header_len = ip_header->ihl * 4;
    if (ip_header->protocol == IPPROTO_TCP) {
        analyze_tcp_header(packet, ethernet_header_length + ip_header_len, 0, ntohs(ip_header->tot_len));
    } else if (ip_header->protocol == IPPROTO_UDP) {
        analyze_udp_header(packet, ethernet_header_length + ip_header_len, 0);
    }
}

void analyze_ipv6_header(const u_char *packet, int ethernet_header_length) {
    struct ip6_hdr *ipv6_header = (struct ip6_hdr *)(packet + ethernet_header_length);
    
    char src_ip[INET6_ADDRSTRLEN], dst_ip[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &ipv6_header->ip6_src, src_ip, INET6_ADDRSTRLEN);
    inet_ntop(AF_INET6, &ipv6_header->ip6_dst, dst_ip, INET6_ADDRSTRLEN);
    
    printf("L3 (IPv6): Src IP: %s | Dst IP: %s\n", src_ip, dst_ip);
    
    // Determine next header
    const char *next_header_name;
    switch (ipv6_header->ip6_nxt) {
        case IPPROTO_TCP:
            next_header_name = "TCP";
            break;
        case IPPROTO_UDP:
            next_header_name = "UDP";
            break;
        case IPPROTO_ICMPV6:
            next_header_name = "ICMPv6";
            break;
        default:
            next_header_name = "Unknown";
            break;
    }
    
    printf("Next Header: %s (%d) | Hop Limit: %d | Traffic Class: %d | Flow Label: 0x%05X | Payload Length: %d\n",
           next_header_name, ipv6_header->ip6_nxt, ipv6_header->ip6_hlim,
           (ntohl(ipv6_header->ip6_flow) >> 20) & 0xFF,
           ntohl(ipv6_header->ip6_flow) & 0xFFFFF,
           ntohs(ipv6_header->ip6_plen));
    
    // Analyze transport layer
    if (ipv6_header->ip6_nxt == IPPROTO_TCP) {
        analyze_tcp_header(packet, ethernet_header_length + sizeof(struct ip6_hdr), 1, ntohs(ipv6_header->ip6_plen) + sizeof(struct ip6_hdr));
    } else if (ipv6_header->ip6_nxt == IPPROTO_UDP) {
        analyze_udp_header(packet, ethernet_header_length + sizeof(struct ip6_hdr), 1);
    }
}

void analyze_arp_header(const u_char *packet, int ethernet_header_length) {
    struct arphdr *arp_header = (struct arphdr *)(packet + ethernet_header_length);
    
    // Get the ARP packet data
    u_char *arp_data = (u_char *)(packet + ethernet_header_length + sizeof(struct arphdr));
    
    printf("L3 (ARP): ");
    
    // Determine operation
    u_int16_t operation = ntohs(arp_header->ar_op);
    switch (operation) {
        case 1:
            printf("Operation: Request (%d) | ", operation);
            break;
        case 2:
            printf("Operation: Reply (%d) | ", operation);
            break;
        default:
            printf("Operation: Unknown (%d) | ", operation);
            break;
    }
    
    // Extract sender and target info (assuming Ethernet/IPv4)
    if (ntohs(arp_header->ar_hrd) == 1 && ntohs(arp_header->ar_pro) == 0x0800) {
        u_char *sender_mac = arp_data;
        u_char *sender_ip = arp_data + 6;
        u_char *target_mac = arp_data + 10;
        u_char *target_ip = arp_data + 16;
        
        printf("Sender IP: %d.%d.%d.%d | Target IP: %d.%d.%d.%d\n",
               sender_ip[0], sender_ip[1], sender_ip[2], sender_ip[3],
               target_ip[0], target_ip[1], target_ip[2], target_ip[3]);
        
        printf("Sender MAC: %02X:%02X:%02X:%02X:%02X:%02X | Target MAC: %02X:%02X:%02X:%02X:%02X:%02X\n",
               sender_mac[0], sender_mac[1], sender_mac[2], sender_mac[3], sender_mac[4], sender_mac[5],
               target_mac[0], target_mac[1], target_mac[2], target_mac[3], target_mac[4], target_mac[5]);
    }
    
    printf("HW Type: %d | Proto Type: 0x%04X | HW Len: %d | Proto Len: %d\n",
           ntohs(arp_header->ar_hrd), ntohs(arp_header->ar_pro),
           arp_header->ar_hln, arp_header->ar_pln);
}

void analyze_tcp_header(const u_char *packet, int ip_header_length, int is_ipv6, int total_packet_length) {
    struct tcphdr *tcp_header = (struct tcphdr *)(packet + ip_header_length);
    
    u_int16_t src_port = ntohs(tcp_header->source);
    u_int16_t dst_port = ntohs(tcp_header->dest);
    
    const char *src_port_name = get_port_name(src_port);
    const char *dst_port_name = get_port_name(dst_port);
    
    printf("L4 (TCP): Src Port: %d", src_port);
    if (src_port_name) printf(" (%s)", src_port_name);
    
    printf(" | Dst Port: %d", dst_port);
    if (dst_port_name) printf(" (%s)", dst_port_name);
    
    printf(" | Seq: %u | Ack: %u | Flags: [%s]\n",
           ntohl(tcp_header->seq), ntohl(tcp_header->ack_seq),
           get_tcp_flags_string(tcp_header->fin | (tcp_header->syn << 1) | 
                               (tcp_header->rst << 2) | (tcp_header->psh << 3) | 
                               (tcp_header->ack << 4) | (tcp_header->urg << 5)));
    
    printf("Window: %d | Checksum: 0x%04X | Header Length: %d bytes\n",
           ntohs(tcp_header->window), ntohs(tcp_header->check), tcp_header->doff * 4);
    
    // Analyze payload
    int tcp_header_len = tcp_header->doff * 4;
    int payload_start = ip_header_length + tcp_header_len;
    
    // Calculate payload length using the passed total_packet_length
    int payload_length = total_packet_length - (is_ipv6 ? sizeof(struct ip6_hdr) : sizeof(struct iphdr)) - tcp_header_len;
    
    if (payload_length > 0) {
        analyze_payload(packet, payload_start, payload_length, src_port, dst_port);
    }
}

void analyze_udp_header(const u_char *packet, int ip_header_length, int is_ipv6) {
    (void)is_ipv6;  // Suppress unused parameter warning
    struct udphdr *udp_header = (struct udphdr *)(packet + ip_header_length);
    
    u_int16_t src_port = ntohs(udp_header->source);
    u_int16_t dst_port = ntohs(udp_header->dest);
    
    const char *src_port_name = get_port_name(src_port);
    const char *dst_port_name = get_port_name(dst_port);
    
    printf("L4 (UDP): Src Port: %d", src_port);
    if (src_port_name) printf(" (%s)", src_port_name);
    
    printf(" | Dst Port: %d", dst_port);
    if (dst_port_name) printf(" (%s)", dst_port_name);
    
    printf(" | Length: %d | Checksum: 0x%04X\n",
           ntohs(udp_header->len), ntohs(udp_header->check));
    
    // Analyze payload
    int payload_start = ip_header_length + sizeof(struct udphdr);
    int payload_length = ntohs(udp_header->len) - sizeof(struct udphdr);
    
    if (payload_length > 0) {
        analyze_payload(packet, payload_start, payload_length, src_port, dst_port);
    }
}

void analyze_payload(const u_char *packet, int payload_start, int payload_length, int src_port, int dst_port) {
    // Determine application protocol based on ports
    const char *app_protocol = "Unknown";
    
    if (src_port == 80 || dst_port == 80) {
        app_protocol = "HTTP";
    } else if (src_port == 443 || dst_port == 443) {
        app_protocol = "HTTPS/TLS";
    } else if (src_port == 53 || dst_port == 53) {
        app_protocol = "DNS";
    }
    
    printf("L7 (Payload): Identified as %s on port %d - %d bytes\n",
           app_protocol, (src_port == 80 || src_port == 443 || src_port == 53) ? src_port : dst_port,
           payload_length);
    
    if (payload_length > 0) {
        printf("Data (first %d bytes):\n", payload_length > 64 ? 64 : payload_length);
        print_hex_dump(packet + payload_start, payload_length > 64 ? 64 : payload_length);
    }
}


