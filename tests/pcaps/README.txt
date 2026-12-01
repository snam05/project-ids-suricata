IDS lab pcaps - sinh tu tests.csv
Client 10.10.10.10 -> Server 10.10.10.20 (Ethernet/IPv4, link-type EN10MB)
Moi test cach nhau 60s trong ALL_tests_combined.pcap de khong anh huong nguong (threshold) cua nhau.

T01 HTTP  /ids-demo-check, UA Mozilla/5.0          -> 1000001
T02 HTTP  /index.html, UA Mozilla/5.0              -> (khong alert)
T03 HTTP  /index.html, UA IDS-LAB-TEST             -> 1000002
T04 HTTP  /index.html, UA Mozilla/5.0              -> (khong alert)
T05 DNS   alert.ids.test A                         -> 1000003
T06 DNS   normal.ids.test A                        -> (khong alert)
T07 HTTP  /ids-demo-check-safe                     -> (khong alert)
T08 HTTP  UA IDS-LAB-TESTX                         -> (khong alert)
T09 DNS   alert.ids.test.evil                      -> (khong alert)
T10 DNS   notalert.ids.test                        -> (khong alert)
T11 HTTP  /ids-demo-check + UA IDS-LAB-TEST        -> 1000001;1000002
T12 HTTP  /ids-demo-check x3 (3 ket noi rieng)     -> 1000001
T13 SYN   20 SYN toi 8000-8019 trong ~4.8s         -> 1000004
T14 SYN   1 SYN toi 8000, khong retry              -> (khong alert)

Chay thu:
  suricata -r T01_http.pcap -S local.rules -l ./log -k none
  snort -c snort.conf -r T01_http.pcap -A console -k none
