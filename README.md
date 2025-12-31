# C-Shark: The Terminal Packet Sniffer

C-Shark is a terminal-based packet sniffer built in C using libpcap, capable of live packet capture, protocol decoding, and filtering across all major network layers.

This was done as part of a 'miniproject' for the CS3.301 Operating Systems and Networks course at IIIT Hyderabad.

## How to Run

1. **Install dependencies**
```bash 
make deps
```

2. Create the executable
```bash
make
```

3. Run the packet sniffer
```bash
sudo ./cshark
```

