# Input: Android dumpsys connectivity. Output: kind|fingerprint material (never logged).
/^[[:space:]]*Active default network: [0-9]+[[:space:]]*$/ {id=$NF}
/NetworkAgentInfo\{network\{[0-9]+\}/ {line=$0;sub(/^.*NetworkAgentInfo\{network\{/,"",line);sub(/\}.*/,"",line);records[line]=$0}
END {
 if(id==""||!(id in records)){print "unknown|";exit}
 s=records[id];if(s~/ni\{MOBILE\[/){print "cellular|";exit}
 if(s!~/ni\{WIFI CONNECTED/){print "unknown|";exit}
 # A Wi-Fi network is public until all local identifiers are available.
 if(s!~/IS_VALIDATED/||!match(s,/TransportInfo: <SSID: "[^"\r\n]+", BSSID: [0-9a-fA-F:]+/)){print "wifi|";exit}
 ident=substr(s,RSTART,RLENGTH);sub(/^TransportInfo: <SSID: /,"",ident)
 b=ident;sub(/^.*, BSSID: /,"",b);if(length(b)!=17||b=="02:00:00:00:00:00"||b=="00:00:00:00:00:00"){print "wifi|";exit}
 if(!match(s,/0\.0\.0\.0\/0 -> [0-9.]+ wlan[0-9]+/)){print "wifi|";exit}
 gw=substr(s,RSTART,RLENGTH);sub(/^0\.0\.0\.0\/0 -> /,"",gw);sub(/ wlan[0-9]+$/,"",gw)
 if(gw=="0.0.0.0"){print "wifi|";exit}
 print "wifi|" ident "|" gw
}
