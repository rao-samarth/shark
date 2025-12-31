// c-shark B-1.2

// Here we present the main menu to the user.
// The user can decide what the shark needs to do
// It's options are to start sniffing (with no restrictions or with some filters)
// to inspect the previous session, or to exit the program altogether...

#include "../include/basics.h"
#include "../include/libpcap.h"
#include "../include/device-discovery.h"
#include "../include/menu.h"

void print_menu()
{
    printf("What do you want the shark to do?\n");
    printf("1. Start Sniffing\n");
    printf("2. Inspect Previous Session\n");
    printf("3. Exit\n");
}

void print_main_menu()
{
    printf("\n[C-Shark] Interface selected. What's next?\n");
    printf("==========================================\n");
    printf("1. Start Sniffing (All Packets)\n");
    printf("2. Start Sniffing (With Filters)\n");
    printf("3. Inspect Last Session\n");
    printf("4. Exit C-Shark\n");
    printf("Select an option (1-4): ");
}

int get_menu_choice()
{
    int choice;
    scanf("%d", &choice);
    return choice;
}

