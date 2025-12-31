// c-shark B-1.1

#include "../include/basics.h"
#include <sys/types.h>
#include "../include/libpcap.h"
#include "../include/device-discovery.h"

// here, we will use the given getifaddrs and freeifaddrs functions
// our aim in this part is to create a numbered list of all available network interfaces

// getifaddrs returns 0 if success and -1 if failure (also sets errno)
// in the parameters of the getifaddrs, we pass a pointer to a pointer of struct ifaddrs

void list_interfaces()
{
    struct ifaddrs *ll_interfaces; // the linkedlist_interfaces
    if (getifaddrs(&ll_interfaces) == -1)
    {
        perror("getifaddrs");
        exit(EXIT_FAILURE);
    }

    struct ifaddrs *temp = ll_interfaces;
    int i;
    for(i=1; temp != NULL; temp = temp->ifa_next, i++)
    {
        printf("%d. %s\n", i, temp->ifa_name);
    }

    printf("\nSelect an interface to sniff (1-%d): ", i-1);

    freeifaddrs(ll_interfaces);
}