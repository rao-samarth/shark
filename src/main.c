// c-shark B main file

#include "../include/basics.h"
#include "../include/device-discovery.h"
#include "../include/libpcap.h"
#include "../include/sniffing-all-packets.h"
#include "../include/menu.h"
#include "../include/packet-storage.h"
#include "../include/packet-filtering.h"

// Signal handler for graceful interruption
pcap_t *global_handle = NULL;

void signal_handler(int signum) {
    if (signum == SIGINT) {
        printf("\n[C-Shark] Capture stopped by user. Returning to menu...\n");
        if (global_handle) {
            pcap_breakloop(global_handle);
        }
    } else if (signum == SIGTERM) {
        printf("\n[C-Shark] Exiting C-Shark. Goodbye!\n");
        free_packet_storage();
        exit(0);
    }
}

int main()
{
    printf("[C-Shark] The Command-Line Packet Predator\n");
    printf("==============================================\n");
    
    // Set up signal handlers
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // We list all the interfaces and ask the user which one they want to choose
    printf("[C-Shark] Searching for available interfaces... Found!\n\n");
    list_interfaces();
    int interface_number;
    scanf("%d", &interface_number);
    
    while (1) {
        // We print the main menu and ask the user what they want to do
        print_main_menu();
        int menu_choice = get_menu_choice();
        
        // Handle EOF (Ctrl+D)
        if (feof(stdin)) {
            printf("\n[C-Shark] EOF detected. Exiting C-Shark. Goodbye!\n");
            free_packet_storage();
            exit(0);
        }
        
        switch (menu_choice) {
            case 1:
                // Start sniffing all packets on the chosen interface
                sniff_all_packets(interface_number);
                break;
                
            case 2:
                // Start sniffing with filters
                sniff_with_filters(interface_number);
                break;
                
            case 3:
                // Inspect last session
                if (packet_count == 0) {
                    printf("[C-Shark] No packets stored in the last session.\n");
                    printf("Run a sniffing session first to capture some packets!\n");
                } else {
                    display_stored_packets_summary();
                    int packet_id;
                    scanf("%d", &packet_id);
                    if (packet_id != 0) {
                        inspect_packet_detailed(packet_id);
                    }
                }
                break;
                
            case 4:
                printf("[C-Shark] Exiting the program. Goodbye!\n");
                free_packet_storage();
                exit(0);
                break;
                
            default:
                printf("Invalid choice. Please select 1-4.\n");
                break;
        }
    }
    
    return 0;
}
