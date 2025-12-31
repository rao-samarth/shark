// this header file is just for the first option presented to the user
// i.e. to sniff all packets on a given interface
// we need a few functions which help us do this

// this function will take an index and return the name of the interface at that index as strdup
char* get_interface_name(int index);

// this function will take the interface number as input
// and will start sniffing all packets on that interface with pcap_open_live()
// will then start sniffing out the packets with the pcap_loop() function
void sniff_all_packets(int interface_number);

// this is the callback function which will be called by pcap_loop for every packet
// it will print the timestamp, length of the packet and the first 16 bytes of the packet
void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet);