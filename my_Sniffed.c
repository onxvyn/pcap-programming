#include <stdlib.h>
#include <stdio.h>
#include <pcap.h>
#include <arpa/inet.h>
#include <ctype.h>
#include "myheader.h"

typedef struct {
  //Ethernet
  const struct ethheader *eth;

  //IP
  const struct ipheader *ip;
  int ip_header_len;

  //TCP
  const struct tcpheader *tcp;
  int tcp_header_len;

  //Payload
  const unsigned char *payload;
  int payload_len;

  // int is_tcp; // TCP가 아니면 0
} packet_info_t;


int parse_packet(const struct pcap_pkthdr *header, const u_char *packet,
                  packet_info_t *info) {
  //Ethernet Header
  info->eth = (struct ethheader *)packet;

  if (ntohs(info->eth->ether_type) != 0x0800) {
    return 0; // IPv4 아니면 파싱 X
  }

  //IP Header
  info->ip = (struct ipheader *)(packet + sizeof(struct ethheader));

  if (info->ip->iph_protocol != IPPROTO_TCP) {
    return 0; // TCP 아니면 파싱 X
  }
  //info->is_tcp = 1;

  //IP 헤더 길이 계산 후 TCP 헤더 위치로 이동
  info->ip_header_len = info->ip->iph_ihl * 4;
  info->tcp = (struct tcpheader *)((unsigned char *)info->ip + info->ip_header_len);

  //TCP 헤더 길이 계산 후 Payload 위치로 이동
  info->tcp_header_len = TH_OFF(info->tcp) * 4;
  info->payload = (unsigned char *)info->tcp + info->tcp_header_len;

  //Payload 길이 = 캡처된 전체 길이 - 모든 헤더 합
  int total_headers_size = sizeof(struct ethheader)
                          + info->ip_header_len
                          + info->tcp_header_len;
  info->payload_len = header->caplen - total_headers_size;

  return 1;
}


void print_packet_info(const packet_info_t *info) {
  printf("\n--- [ Packet Captured! ] ---\n");

  //Ethernet Header
  printf("[Ethernet Header]\n");
  printf("  Src MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
         info->eth->ether_shost[0], info->eth->ether_shost[1], info->eth->ether_shost[2],
         info->eth->ether_shost[3], info->eth->ether_shost[4], info->eth->ether_shost[5]);
  printf("  Dst MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
         info->eth->ether_dhost[0], info->eth->ether_dhost[1], info->eth->ether_dhost[2],
         info->eth->ether_dhost[3], info->eth->ether_dhost[4], info->eth->ether_dhost[5]);

  //IP Header
  printf("[IP Header]\n");
  printf("  Src IP : %s\n", inet_ntoa(info->ip->iph_sourceip));
  printf("  Dst IP : %s\n", inet_ntoa(info->ip->iph_destip));

  //TCP Header
  printf("[TCP Header]\n");
  printf("  Src Port: %d\n", ntohs(info->tcp->tcp_sport));
  printf("  Dst Port: %d\n", ntohs(info->tcp->tcp_dport));

  //HTTP Message / Payload
  printf("[HTTP Message / Payload (Length: %d bytes)]\n", info->payload_len);

  if (info->payload_len > 0) {
    printf("  Message:\n");
    for (int i = 0; i < info->payload_len; i++) {
      unsigned char c = info->payload[i];
      if (isprint(c) || c == '\n' || c == '\r') {
        putchar(c);
      } else {
        putchar('.');
      }
    }
    printf("\n");

  } else {
    printf("  (No Application Data)\n");
  }

  printf("----------------------------\n");
}


void got_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
  packet_info_t info = {0};

  if (parse_packet(header, packet, &info)) {
    print_packet_info(&info);
  }
}


int main() {
  pcap_t *handle;
  char errbuf[PCAP_ERRBUF_SIZE];
  struct bpf_program fp;

  char filter_exp[] = "tcp port 80";
  bpf_u_int32 net;

  //handle = pcap_open_live("enp0s3", BUFSIZ, 1, 1000, errbuf);
  handle = pcap_open_live("eth0", BUFSIZ, 1, 1000, errbuf);
  if (handle == NULL) {
    fprintf(stderr, "Couldn't open device: %s\n", errbuf);
    return 2;
  }

  if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
    fprintf(stderr, "Couldn't parse filter %s: %s\n", filter_exp, pcap_geterr(handle));
    return 2;
  }

  if (pcap_setfilter(handle, &fp) == -1) {
    fprintf(stderr, "Couldn't install filter %s: %s\n", filter_exp, pcap_geterr(handle));
    return 2;
  }

  printf("Starting packet capture (Filter: TCP)...\n");
  pcap_loop(handle, -1, got_packet, NULL);

  pcap_close(handle);
  return 0;
}