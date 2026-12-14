# RouterOS 7.5. Import creates a test script only; no firewall or scheduler changes.
/system script add name=send-security-metrics-v2-test policy=read,test source={
    :local endpoint "https://teslaelectronic.ir/security.php";
    :local apiToken "man1988";
    # The export puts ether3 in WAN; ether1 is also tracked, not labeled WAN.
    :local primaryWan "ether3 - TDLTE";
    :local extraPort "ether1 - 2nd Wifi Acp";
    :local blockList "blocked_attackers";
    :if ($apiToken = "REPLACE_WITH_API_TOKEN") do={ :error "Set apiToken to the value of API_TOKEN in security.php first"; };

    # Quote a JSON string; never cut a UTF-8 character in half.
    :local jsonStr do={
        :local text [:tostr $1];
        :if ([:len $text] > $2) do={ :set text ""; };
        :local ctl "\00\01\02\03\04\05\06\07\08\09\0A\0B\0C\0D\0E\0F\10\11\12\13\14\15\16\17\18\19\1A\1B\1C\1D\1E\1F\7F";
        :local quoted "\"";
        :if ([:len $text] > 0) do={
            :for pos from=0 to=([:len $text] - 1) do={
                :local ch [:pick $text $pos ($pos + 1)];
                :if (($ch = "\"") or ($ch = "\\")) do={
                    :set quoted ($quoted . "\\" . $ch);
                } else={
                    :if ([:typeof [:find $ctl $ch]] = "num") do={
                        :set quoted ($quoted . " ");
                    } else={ :set quoted ($quoted . $ch); };
                };
            };
        };
        :return ($quoted . "\"");
    };

    # Accept w/d/h/m/s notation or a week/day prefix followed by HH:MM:SS.
    :local uptimeSeconds do={
        :local text [:tostr $1];
        :if (($text ~ "^([0-9]+w)?([0-9]+d)?([0-9]+h)?([0-9]+m)?[0-9]+s\$") = false) do={
            :if (($text ~ "^([0-9]+w)?([0-9]+d)?[0-9]+:[0-9]+:[0-9]+\$") = false) do={
                :if (($text ~ "^([0-9]+w)?([0-9]+d)?([0-9]+h)?[0-9]+m\$") = false) do={
                    :if (($text ~ "^([0-9]+w)?([0-9]+d)?[0-9]+h\$") = false) do={
                        :if (($text ~ "^([0-9]+w)?[0-9]+d\$") = false) do={
                            :if (($text ~ "^[0-9]+w\$") = false) do={ :error ("Unsupported uptime: " . $text); };
                        };
                    };
                };
            };
        };
        :local sum 0;
        :local value 0;
        :local colonIndex 0;
        :for pos from=0 to=([:len $text] - 1) do={
            :local ch [:pick $text $pos ($pos + 1)];
            :local digit [:find "0123456789" $ch];
            :if ([:typeof $digit] = "num") do={
                :set value (($value * 10) + $digit);
            } else={
                :local factor 1;
                :if ($ch = "w") do={ :set factor 604800; };
                :if ($ch = "d") do={ :set factor 86400; };
                :if ($ch = "h") do={ :set factor 3600; };
                :if ($ch = "m") do={ :set factor 60; };
                :if ($ch = ":") do={
                    :if ($colonIndex = 0) do={ :set factor 3600; } else={ :set factor 60; };
                    :set colonIndex ($colonIndex + 1);
                };
                :set sum ($sum + ($value * $factor));
                :set value 0;
            };
        };
        :return ($sum + $value);
    };

    :local up [:tostr [/system resource get uptime]];
    :local upSec [$uptimeSeconds $up];
    :local portRows "";
    :local portCount 0;
    :local primaryFound false;
    :local extraFound false;
    # Prioritize the WAN and the additional monitored port, even if links are down.
    :foreach intId in=[/interface find] do={
        :local intName [/interface get $intId name];
        :if ($intName = $primaryWan) do={ :set primaryFound true; };
        :if ($intName = $extraPort) do={ :set extraFound true; };
    };
    :if ($primaryFound = false) do={
        :error "WAN name does not match /interface print; check primaryWan in script source";
    };
    :if ($extraFound = false) do={ :log warning "MikroTik metrics v2: additional interface not found"; };
    :local wanCounted false;
    :for pass from=1 to=2 do={
        :foreach intId in=[/interface find] do={
            :local intName [/interface get $intId name];
            :local priorityPort (($intName = $primaryWan) or ($intName = $extraPort));
            :if ((($pass = 1) and $priorityPort) or (($pass = 2) and ($priorityPort = false))) do={
                :if (($portCount < 32) and ([:len $intName] <= 96)) do={
                    :local rxVal -1;
                    :local txVal -1;
                    :do {
                        :set rxVal [:tonum [/interface get $intId rx-byte]];
                        :set txVal [:tonum [/interface get $intId tx-byte]];
                    } on-error={ :set rxVal -1; :set txVal -1; };
                    :if (([:typeof $rxVal] = "num") and ([:typeof $txVal] = "num")) do={
                        :if (($rxVal >= 0) and ($txVal >= 0)) do={
                            :local isUp 0;
                            :local isOff 0;
                            :if ([/interface get $intId running] = true) do={ :set isUp 1; };
                            :if ([/interface get $intId disabled] = true) do={ :set isOff 1; };
                            :if ($portCount > 0) do={ :set portRows ($portRows . ","); };
                            :set portRows ($portRows . "{\"name\":" . [$jsonStr $intName 96] . ",\"rx\":" . $rxVal . ",\"tx\":" . $txVal . ",\"running\":" . $isUp . ",\"disabled\":" . $isOff . "}");
                            :set portCount ($portCount + 1);
                            :if ($intName = $primaryWan) do={ :set wanCounted true; };
                        };
                    };
                };
            };
        };
        :if (($pass = 1) and ($wanCounted = false)) do={ :error "Missing RX/TX counters for the WAN interface"; };
    };

    :local cpuVal [/system resource get cpu-load];
    :local ramFree [/system resource get free-memory];
    :local ramTotal [/system resource get total-memory];
    :local diskFree [/system resource get free-hdd-space];
    :local diskTotal [/system resource get total-hdd-space];
    :local boardName [/system resource get board-name];
    :local rosVersion [/system resource get version];
    :local payload ("{\"schema\":2,\"cpu\":" . $cpuVal . ",\"free_memory\":" . $ramFree . ",\"total_memory\":" . $ramTotal . ",\"free_disk\":" . $diskFree . ",\"total_disk\":" . $diskTotal);
    :set payload ($payload . ",\"uptime\":" . [$jsonStr $up 64] . ",\"uptime_s\":" . $upSec . ",\"board\":" . [$jsonStr $boardName 96] . ",\"version\":" . [$jsonStr $rosVersion 96] . ",\"wan\":" . [$jsonStr $primaryWan 96] . ",\"interfaces\":[" . $portRows . "]");

    :do {
        :local blockIds [/ip firewall address-list find where list=$blockList and disabled=no];
        :local blockRows "";
        :local kept 0;
        :foreach rec in=$blockIds do={
            :if (($kept < 100) and ([:len $blockRows] < 6000)) do={
                :local addrVal [:tostr [/ip firewall address-list get $rec address]];
                :if (([:len $addrVal] > 0) and ([:len $addrVal] <= 128)) do={
                    :local ttl "";
                    :do { :set ttl [:tostr [/ip firewall address-list get $rec timeout]]; } on-error={ :set ttl ""; };
                    :if ($kept > 0) do={ :set blockRows ($blockRows . ","); };
                    :set blockRows ($blockRows . "{\"address\":" . [$jsonStr $addrVal 128] . ",\"timeout\":" . [$jsonStr $ttl 64] . "}");
                    :set kept ($kept + 1);
                };
            };
        };
        :set payload ($payload . ",\"blocked\":{\"name\":" . [$jsonStr $blockList 96] . ",\"total\":" . [:len $blockIds] . ",\"items\":[" . $blockRows . "]}");
    } on-error={ :log warning "MikroTik metrics v2: address-list unavailable"; };

    :do {
        :local drops 0;
        :foreach rule in=[/ip firewall filter find where chain=input and action=drop and disabled=no] do={
            :local packetsVal [:tonum [/ip firewall filter get $rule packets]];
            :if ([:typeof $packetsVal] != "num") do={ :error "Counter unavailable"; };
            :set drops ($drops + $packetsVal);
        };
        :set payload ($payload . ",\"drop\":" . $drops);
    } on-error={ :log warning "MikroTik metrics v2: drop counters unavailable"; };
    :do {
        :local tracked [/ip firewall connection print count-only];
        :set payload ($payload . ",\"conntrack\":" . $tracked);
    } on-error={ :log warning "MikroTik metrics v2: connection count unavailable"; };

    :do {
        :local serviceIds [/ip service find where disabled=no];
        :local rows "";
        :local kept 0;
        :foreach rec in=$serviceIds do={
            :if (($kept < 24) and ([:len $rows] < 6000)) do={
                :local svcName [/ip service get $rec name];
                :local svcPort [/ip service get $rec port];
                :local svcAddr [:tostr [/ip service get $rec address]];
                :if ([:len $svcAddr] > 512) do={ :set svcAddr "Address restrictions too long to display"; };
                :if ($kept > 0) do={ :set rows ($rows . ","); };
                :set rows ($rows . "{\"name\":" . [$jsonStr $svcName 48] . ",\"port\":" . $svcPort . ",\"address\":" . [$jsonStr $svcAddr 512] . "}");
                :set kept ($kept + 1);
            };
        };
        :local limited 0;
        :if ($kept < [:len $serviceIds]) do={ :set limited 1; };
        :set payload ($payload . ",\"services\":[" . $rows . "],\"services_limited\":" . $limited);
    } on-error={ :log warning "MikroTik metrics v2: IP services unavailable"; };

    :do {
        :local natIds [/ip firewall nat find where chain=dstnat and action=dst-nat and disabled=no];
        :local rows "";
        :local kept 0;
        :foreach rec in=$natIds do={
            :if (($kept < 50) and ([:len $rows] < 9000)) do={
                :local proto [/ip firewall nat get $rec protocol];
                :local dport [/ip firewall nat get $rec dst-port];
                :local target [/ip firewall nat get $rec to-addresses];
                :local targetPort [/ip firewall nat get $rec to-ports];
                :local inIf [/ip firewall nat get $rec in-interface];
                :local inList [/ip firewall nat get $rec in-interface-list];
                :if ($kept > 0) do={ :set rows ($rows . ","); };
                :set rows ($rows . "{\"protocol\":" . [$jsonStr $proto 24] . ",\"port\":" . [$jsonStr $dport 128] . ",\"to\":" . [$jsonStr $target 128] . ",\"to_port\":" . [$jsonStr $targetPort 128] . ",\"interface\":" . [$jsonStr $inIf 96] . ",\"interface_list\":" . [$jsonStr $inList 96] . "}");
                :set kept ($kept + 1);
            };
        };
        :local limited 0;
        :if ($kept < [:len $natIds]) do={ :set limited 1; };
        :set payload ($payload . ",\"forwards\":[" . $rows . "],\"forwards_limited\":" . $limited);
    } on-error={ :log warning "MikroTik metrics v2: DST-NAT unavailable"; };

    :do {
        :local leaseIds [/ip dhcp-server lease find where status=bound];
        :local rows "";
        :local kept 0;
        :foreach rec in=$leaseIds do={
            :if (($kept < 150) and ([:len $rows] < 10000)) do={
                :local devMac [:tostr [/ip dhcp-server lease get $rec active-mac-address]];
                :local devIp [:tostr [/ip dhcp-server lease get $rec active-address]];
                :if (([:len $devMac] = 17) and ([:len $devIp] > 0)) do={
                    :local devName [/ip dhcp-server lease get $rec host-name];
                    :local devSeen [/ip dhcp-server lease get $rec last-seen];
                    :if ($kept > 0) do={ :set rows ($rows . ","); };
                    :set rows ($rows . "{\"mac\":" . [$jsonStr $devMac 17] . ",\"ip\":" . [$jsonStr $devIp 45] . ",\"name\":" . [$jsonStr $devName 128] . ",\"last_seen\":" . [$jsonStr $devSeen 64] . "}");
                    :set kept ($kept + 1);
                };
            };
        };
        :local limited 0;
        :if ($kept < [:len $leaseIds]) do={ :set limited 1; };
        :set payload ($payload . ",\"clients\":[" . $rows . "],\"clients_limited\":" . $limited);
    } on-error={ :log warning "MikroTik metrics v2: DHCP leases unavailable"; };

    :do {
        :local eventIds [/log find where message~"^(login failure for user |user .+ logged in( |\$)|PORT_SCAN:|LOGIN_ATTACK:|SSH_ATTACK:)"];
        :local rows "";
        :local kept 0;
        :local total [:len $eventIds];
        :local first ($total - 30);
        :if ($first < 0) do={ :set first 0; };
        :if ($total > 0) do={
            :for pos from=($total - 1) to=$first step=-1 do={
                :if ([:len $rows] < 10000) do={
                    :local rec [:pick $eventIds $pos];
                    :local msg [:tostr [/log get $rec message]];
                    :local msgTime [:tostr [/log get $rec time]];
                    :if (([:len $msg] > 0) and ([:len $msg] <= 320) and ([:len $msgTime] > 0) and ([:len $msgTime] <= 64)) do={
                        :if ($kept > 0) do={ :set rows ($rows . ","); };
                        :set rows ($rows . "{\"id\":" . [$jsonStr [:tostr $rec] 32] . ",\"time\":" . [$jsonStr $msgTime 64] . ",\"message\":" . [$jsonStr $msg 320] . "}");
                        :set kept ($kept + 1);
                    };
                };
            };
        };
        :local limited 0;
        :if ($kept < $total) do={ :set limited 1; };
        :set payload ($payload . ",\"events\":[" . $rows . "],\"events_limited\":" . $limited);
    } on-error={ :log warning "MikroTik metrics v2: security log unavailable"; };

    :set payload ($payload . "}");
    :if ([:len $payload] > 60000) do={ :error "Metrics payload too large"; };
    :local headers ("Content-Type:application/json,X-Auth-Token:" . $apiToken);
    :local result [/tool fetch url=$endpoint http-method=post http-header-field=$headers http-data=$payload check-certificate=yes output=user as-value];
    :local body [:tostr ($result->"data")];
    :if ((($result->"status") = "finished") and ($body ~ "\"status\"[ ]*:[ ]*\"success\"")) do={
        :log info ("MikroTik metrics v2: saved; interfaces=" . $portCount);
        :put $body;
    } else={
        :log warning "MikroTik metrics v2: unexpected API response";
        :error "Server did not confirm telemetry storage; verify active security.php";
    };
}
