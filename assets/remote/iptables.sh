#!/bin/bash

SUDO=$(if [ $(id -u $whoami) -gt 0 ]; then echo "sudo "; fi)
[ -z $SUDO ] || sudo -n true 2>/dev/null || (echo "Failed to use sudo" && exit 1)
TYPE="ALL"
IP_VERSION="4"
LOCAL_PORT=65536
REMOTE_IP=""
REMOTE_PORT=65536

check_system () {
    source '/etc/os-release'
    # 按 ID 与 ID_LIKE 识别，Rocky / Alma / RHEL 等与 CentOS 走同一分支，否则重启后规则不会恢复
    local like=" $ID $ID_LIKE "
    if [[ $like == *" centos "* || $like == *" rhel "* || $like == *" fedora "* ]]; then
        OS_FAMILY="centos"
        UPDATE="$SUDO yum makecache -y"
        INSTALL="$SUDO yum install -y"
    elif [[ $like == *" debian "* || $like == *" ubuntu "* ]]; then
        OS_FAMILY="debian"
        UPDATE="$SUDO apt update -y"
        INSTALL="$SUDO apt install -y --no-install-recommends"
    elif [[ $ID == "alpine" ]]; then
        OS_FAMILY="alpine"
        UPDATE="$SUDO apk update"
        INSTALL="$SUDO apk add --no-cache"
    fi
    # Not force to exit if the system is not supported
    [[ -d /run/systemd/system ]] && IS_SYSTEMD=1
    [[ -d /run/openrc ]] && IS_OPENRC=1
}

install_python () {
    python3 -V > /dev/null 2>&1 && return 0
    (python -V > /dev/null 2>&1 || python2 -V > /dev/null 2>&1) && return 0
    $INSTALL python3 || ($UPDATE && $INSTALL python3) || $INSTALL python || ($UPDATE && $INSTALL python) || $INSTALL python2 || ($UPDATE && $INSTALL python2)
}

install_iptables () {
    iptables -V > /dev/null 2>&1 && iptables-restore --test /dev/null && return 0
    $INSTALL iptables || ($UPDATE && $INSTALL iptables) || (echo "Failed to install iptables" && exit 1)
}

install_ip6tables () {
    ip6tables -V > /dev/null 2>&1 && ip6tables-restore --test /dev/null && return 0
    $INSTALL ip6tables || ($UPDATE && $INSTALL ip6tables) || (echo "Failed to install ip6tables" && exit 1)
}

install_ip () {
    ip a > /dev/null && return 0
    if [[ $OS_FAMILY == "centos" ]]; then
        $INSTALL iproute || ($UPDATE && $INSTALL iproute) || (echo "Failed to install iproute" && exit 1)
    elif [[ $OS_FAMILY == "debian" ]]; then
        $INSTALL iproute2 || ($UPDATE && $INSTALL iproute2) || (echo "Failed to install iproute2" && exit 1)
    else
        echo "ip command not found" && exit 1
    fi
}

# 本机所有全局 IPv4 地址
local_ips () {
    ip -4 -o address show scope global | awk '{split($4, a, "/"); print a[1]}' | sort -u
}

# 访问某个目标时内核会使用的源地址。不能自己从网卡列表里猜：
# 装了 docker 的机器上会猜成 172.17.0.1，转发就不通了
snat_ip () {
    ip -4 route get "$1" 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}'
}

delete_service () {
    [[ -z $1 ]] && SERVICE="aurora@${LOCAL_PORT}.service" || SERVICE=$1
    if [[ $IS_SYSTEMD -eq 1 ]]; then
        systemctl is-active --quiet $SERVICE > /dev/null 2>&1 && $SUDO systemctl stop $SERVICE
        systemctl is-enabled --quiet $SERVICE > /dev/null 2>&1 && $SUDO systemctl disable $SERVICE
    fi
}

check_ipt_restore_file () {
    if [[ $OS_FAMILY == "centos" ]]; then
        IPT_PATH="/etc/sysconfig"
    elif [[ $OS_FAMILY == "debian" ]]; then
        IPT_PATH="/etc/iptables"
    fi
    if [[ -n $IPT_PATH && ! -d $IPT_PATH ]]; then
        $SUDO mkdir -p $IPT_PATH
    fi
    if [[ $OS_FAMILY == "centos" ]]; then
        IPT_RESTORE_FILE=$IPT_PATH/iptables
        IPT6_RESTORE_FILE=$IPT_PATH/ip6tables
    elif [[ $OS_FAMILY == "debian" ]]; then
        IPT_RESTORE_FILE=$IPT_PATH/rules.v4
        IPT6_RESTORE_FILE=$IPT_PATH/rules.v6
    fi
    if [[ -n $IPT_RESTORE_FILE && ! -f $IPT_RESTORE_FILE ]]; then
        $SUDO touch $IPT_RESTORE_FILE
    fi
    if [[ -n $IPT6_RESTORE_FILE && ! -f $IPT6_RESTORE_FILE ]]; then
        $SUDO touch $IPT6_RESTORE_FILE
    fi
}

install_ipt_service () {
    # /usr/lib/systemd/system/iptables.service (iptables-services)
    if [[ $OS_FAMILY == "centos" ]]; then
        RULE_PATH="/etc/sysconfig/iptables"
    # /lib/systemd/system/netfilter-persistent.service (iptables-persistent)
    elif [[ $OS_FAMILY == "debian" ]]; then
        RULE_PATH="/etc/iptables/rules.v4"
    fi
    [[ -z $RULE_PATH ]] && return 0
    IPTABLES_RESTORE_PATH=$(which iptables-restore)
    [[ -z $IPTABLES_RESTORE_PATH ]] && return 0
    $SUDO tee /etc/systemd/system/iptables-restore.service > /dev/null <<EOF
[Unit]
Description=Restore iptables rules by Aurora Admin Panel

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c '$IPTABLES_RESTORE_PATH -c < $RULE_PATH'

[Install]
WantedBy=multi-user.target
EOF
    check_ipt_restore_file
}

install_ipt6_service () {
    # /usr/lib/systemd/system/ip6tables.service (iptables-services)
    if [[ $OS_FAMILY == "centos" ]]; then
        RULE6_PATH="/etc/sysconfig/ip6tables"
    # /lib/systemd/system/netfilter-persistent.service (iptables-persistent)
    elif [[ $OS_FAMILY == "debian" ]]; then
        RULE6_PATH="/etc/iptables/rules.v6"
    fi
    [[ -z $RULE6_PATH ]] && return 0
    IP6TABLES_RESTORE_PATH=$(which ip6tables-restore)
    [[ -z $IP6TABLES_RESTORE_PATH ]] && return 0
    $SUDO tee /etc/systemd/system/ip6tables-restore.service > /dev/null <<EOF
[Unit]
Description=Restore ip6tables rules by Aurora Admin Panel

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c '$IP6TABLES_RESTORE_PATH -c < $RULE6_PATH'

[Install]
WantedBy=multi-user.target
EOF
    check_ipt_restore_file
}

install_ipt_timer () {
    $SUDO tee /etc/systemd/system/iptables-check.service > /dev/null <<EOF
[Unit]
Description=Update iptables snat rules by Aurora Admin Panel

[Service]
ExecStart=/usr/local/bin/iptables.sh check
EOF
    $SUDO tee /etc/systemd/system/iptables-check.timer > /dev/null <<EOF
[Unit]
Description=Update iptables snat rules by Aurora Admin Panel

[Timer]
OnBootSec=60s
OnUnitActiveSec=60s
Unit=iptables-check.service

[Install]
WantedBy=timers.target
EOF
}

check_ipt_service () {
    if [[ $IS_SYSTEMD -eq 1 ]]; then
        ! systemctl is-active --quiet iptables-restore.service > /dev/null 2>&1 && install_ipt_service && \
        $SUDO systemctl daemon-reload && \
        $SUDO systemctl enable --now iptables-restore.service > /dev/null 2>&1
        # systemctl enable output is stderr, use 2>&1 redirection to ignore it
    fi
    # Not force to exit if the system does not use the systemd
    if [[ $IS_OPENRC -eq 1 ]]; then
        rc-update add iptables > /dev/null
    fi
}

check_ipt6_service () {
    if [[ $IS_SYSTEMD -eq 1 ]]; then
        ! systemctl is-active --quiet ip6tables-restore.service > /dev/null 2>&1 && install_ipt6_service && \
        $SUDO systemctl daemon-reload && \
        $SUDO systemctl enable --now ip6tables-restore.service > /dev/null 2>&1
        # systemctl enable output is stderr, use 2>&1 redirection to ignore it
    fi
    # Not force to exit if the system does not use the systemd
    if [[ $IS_OPENRC -eq 1 ]]; then
        rc-update add ip6tables > /dev/null
    fi
}

check_ipt_timer () {
    [[ $IS_SYSTEMD -ne 1 ]] && return 0
    ! systemctl is-enabled --quiet iptables-check.timer > /dev/null 2>&1 && install_ipt_timer && \
    $SUDO systemctl daemon-reload && \
    $SUDO systemctl enable iptables-check.timer > /dev/null 2>&1 && \
    $SUDO systemctl start iptables-check.timer > /dev/null 2>&1
}

save_iptables () {
    check_ipt_restore_file
    if [[ $OS_FAMILY == "centos" || $OS_FAMILY == "debian" ]]; then
        [[ -f $IPT_RESTORE_FILE ]] && $SUDO iptables-save -c | $SUDO tee $IPT_RESTORE_FILE > /dev/null
        [[ -f $IPT6_RESTORE_FILE ]] && $SUDO ip6tables-save -c | $SUDO tee $IPT6_RESTORE_FILE > /dev/null
    elif [[ $IS_OPENRC -eq 1 ]]; then
        # /etc/iptables/rules-save
        /etc/init.d/iptables save > /dev/null
        # /etc/iptables/rules6-save
        /etc/init.d/ip6tables save > /dev/null
    fi
}

set_forward () {
    # ipv4
    if [[ $(cat /proc/sys/net/ipv4/ip_forward) -ne 1 ]]; then
        if [[ -z $($SUDO grep "net.ipv4.ip_forward" /etc/sysctl.conf) ]]; then
            echo "net.ipv4.ip_forward = 1" | $SUDO tee -a /etc/sysctl.conf > /dev/null
        else
            $SUDO sed -i "s/.*net.ipv4.ip_forward.*/net.ipv4.ip_forward = 1/g" /etc/sysctl.conf > /dev/null
        fi
    fi

    # ipv6 support
    if [[ $(cat /proc/sys/net/ipv6/conf/all/accept_ra) -ne 2 ]]; then
        if [[ -z $($SUDO grep "net.ipv6.conf.all.accept_ra" /etc/sysctl.conf) ]]; then
            echo "net.ipv6.conf.all.accept_ra = 2" | $SUDO tee -a /etc/sysctl.conf > /dev/null
        else
            $SUDO sed -i "s/.*net.ipv6.conf.all.accept_ra.*/net.ipv6.conf.all.accept_ra = 2/g" /etc/sysctl.conf > /dev/null
        fi
    fi
    if [[ $(cat /proc/sys/net/ipv6/conf/all/forwarding) -ne 1 ]]; then
        if [[ -z $($SUDO grep "net.ipv6.conf.all.forwarding" /etc/sysctl.conf) ]]; then
            echo "net.ipv6.conf.all.forwarding = 1" | $SUDO tee -a /etc/sysctl.conf > /dev/null
        else
            $SUDO sed -i "s/.*net.ipv6.conf.all.forwarding.*/net.ipv6.conf.all.forwarding = 1/g" /etc/sysctl.conf > /dev/null
        fi
    fi

    # recover sysctl confs after reboot by systemd (accept_ra)
    SYSCTL_CONF_LN="/etc/sysctl.d/00-local.conf"
    if [[ ! -L $SYSCTL_CONF_LN ]]; then
        [[ ! -d $(dirname $SYSCTL_CONF_LN) ]] && $SUDO rm -f $(dirname $SYSCTL_CONF_LN) && $SUDO mkdir $(dirname $SYSCTL_CONF_LN) > /dev/null 2>&1
        $SUDO ln -sf /etc/sysctl.conf $SYSCTL_CONF_LN > /dev/null 2>&1
    fi
    $SUDO sysctl -p && $SUDO sysctl --system > /dev/null 2>&1

    # check and make sure ip_forward enabled
    [[ $(cat /proc/sys/net/ipv4/ip_forward) -ne 1 ]] && echo 1 | $SUDO tee /proc/sys/net/ipv4/ip_forward
    # ipv6 support
    [[ $(cat /proc/sys/net/ipv6/conf/all/accept_ra) -ne 2 ]] && echo 2 | $SUDO tee /proc/sys/net/ipv6/conf/all/accept_ra
    [[ $(cat /proc/sys/net/ipv6/conf/all/forwarding) -ne 1 ]] && echo 1 | $SUDO tee /proc/sys/net/ipv6/conf/all/forwarding
}

forward4 () {
    if [[ $TYPE == "ALL" || $TYPE == "TCP" ]]
    then
        $SUDO iptables -t nat -A POSTROUTING -d $REMOTE_IP -p tcp --dport $REMOTE_PORT -j SNAT --to-source $INET -m comment --comment "BACKWARD $LOCAL_PORT->$REMOTE_IP:$REMOTE_PORT"
        $SUDO iptables -t nat -A PREROUTING -p tcp --dport $LOCAL_PORT -j DNAT --to-destination $REMOTE_IP:$REMOTE_PORT  -m comment --comment "FORWARD $LOCAL_PORT->$REMOTE_IP:$REMOTE_PORT"
        # for ipt port traffic monitor
        $SUDO iptables -I FORWARD -p tcp -d $REMOTE_IP --dport $REMOTE_PORT -j ACCEPT -m comment --comment "UPLOAD $LOCAL_PORT->$REMOTE_IP:$REMOTE_PORT"
        $SUDO iptables -I FORWARD -p tcp -s $REMOTE_IP -j ACCEPT -m comment --comment "DOWNLOAD $LOCAL_PORT->$REMOTE_IP:$REMOTE_PORT"
    fi
    if [[ $TYPE == "ALL" || $TYPE == "UDP" ]]
    then
        $SUDO iptables -t nat -A POSTROUTING -d $REMOTE_IP -p udp --dport $REMOTE_PORT -j SNAT --to-source $INET -m comment --comment "BACKWARD $LOCAL_PORT->$REMOTE_IP:$REMOTE_PORT"
        $SUDO iptables -t nat -A PREROUTING -p udp --dport $LOCAL_PORT -j DNAT --to-destination $REMOTE_IP:$REMOTE_PORT  -m comment --comment "FORWARD $LOCAL_PORT->$REMOTE_IP:$REMOTE_PORT"
        # for ipt port traffic monitor
        $SUDO iptables -I FORWARD -p udp -d $REMOTE_IP --dport $REMOTE_PORT -j ACCEPT -m comment --comment "UPLOAD-UDP $LOCAL_PORT->$REMOTE_IP:$REMOTE_PORT"
        $SUDO iptables -I FORWARD -p udp -s $REMOTE_IP -j ACCEPT -m comment --comment "DOWNLOAD-UDP $LOCAL_PORT->$REMOTE_IP:$REMOTE_PORT"
    fi
}

forward6 () {
    if [[ $TYPE == "ALL" || $TYPE == "TCP" ]]
    then
        $SUDO ip6tables -t nat -A POSTROUTING -d $REMOTE_IP -p tcp --dport $REMOTE_PORT -j MASQUERADE -m comment --comment "BACKWARD $LOCAL_PORT->[$REMOTE_IP]:$REMOTE_PORT"
        $SUDO ip6tables -t nat -A PREROUTING -p tcp --dport $LOCAL_PORT -j DNAT --to-destination "[$REMOTE_IP]":$REMOTE_PORT  -m comment --comment "FORWARD $LOCAL_PORT->[$REMOTE_IP]:$REMOTE_PORT"
        # for ipt port traffic monitor
        $SUDO ip6tables -I FORWARD -p tcp -d $REMOTE_IP --dport $REMOTE_PORT -j ACCEPT -m comment --comment "UPLOAD $LOCAL_PORT->[$REMOTE_IP]:$REMOTE_PORT"
        $SUDO ip6tables -I FORWARD -p tcp -s $REMOTE_IP -j ACCEPT -m comment --comment "DOWNLOAD $LOCAL_PORT->[$REMOTE_IP]:$REMOTE_PORT"
    fi
    if [[ $TYPE == "ALL" || $TYPE == "UDP" ]]
    then
        $SUDO ip6tables -t nat -A POSTROUTING -d $REMOTE_IP -p udp --dport $REMOTE_PORT -j MASQUERADE -m comment --comment "BACKWARD $LOCAL_PORT->[$REMOTE_IP]:$REMOTE_PORT"
        $SUDO ip6tables -t nat -A PREROUTING -p udp --dport $LOCAL_PORT -j DNAT --to-destination "[$REMOTE_IP]":$REMOTE_PORT  -m comment --comment "FORWARD $LOCAL_PORT->[$REMOTE_IP]:$REMOTE_PORT"
        # for ipt port traffic monitor
        $SUDO ip6tables -I FORWARD -p udp -d $REMOTE_IP --dport $REMOTE_PORT -j ACCEPT -m comment --comment "UPLOAD-UDP $LOCAL_PORT->[$REMOTE_IP]:$REMOTE_PORT"
        $SUDO ip6tables -I FORWARD -p udp -s $REMOTE_IP -j ACCEPT -m comment --comment "DOWNLOAD-UDP $LOCAL_PORT->[$REMOTE_IP]:$REMOTE_PORT"
    fi
}

forward () {
    set_forward
    if [[ $IP_VERSION == "4" ]]; then
        forward4
    elif [[ $IP_VERSION == "6" ]]; then
        forward6
    fi
    save_iptables
}

monitor () {
    set_forward
    if [ $TYPE == "ALL" ] || [ $TYPE == "TCP" ]
    then
        $SUDO iptables -A INPUT -p tcp --dport $LOCAL_PORT -j ACCEPT -m comment --comment "UPLOAD $LOCAL_PORT->$REMOTE_IP"
        $SUDO iptables -A OUTPUT -p tcp  --sport $LOCAL_PORT -j ACCEPT -m comment --comment "DOWNLOAD $LOCAL_PORT->$REMOTE_IP"
        $SUDO ip6tables -A INPUT -p tcp --dport $LOCAL_PORT -j ACCEPT -m comment --comment "UPLOAD $LOCAL_PORT->$REMOTE_IP"
        $SUDO ip6tables -A OUTPUT -p tcp  --sport $LOCAL_PORT -j ACCEPT -m comment --comment "DOWNLOAD $LOCAL_PORT->$REMOTE_IP"
    fi
    if [ $TYPE == "ALL" ] || [ $TYPE == "UDP" ]
    then
        $SUDO iptables -A INPUT -p udp --dport $LOCAL_PORT -j ACCEPT -m comment --comment "UPLOAD-UDP $LOCAL_PORT->$REMOTE_IP"
        $SUDO iptables -A OUTPUT -p udp --sport $LOCAL_PORT -j ACCEPT -m comment --comment "DOWNLOAD-UDP $LOCAL_PORT->$REMOTE_IP"
        $SUDO ip6tables -A INPUT -p udp --dport $LOCAL_PORT -j ACCEPT -m comment --comment "UPLOAD-UDP $LOCAL_PORT->$REMOTE_IP"
        $SUDO ip6tables -A OUTPUT -p udp --sport $LOCAL_PORT -j ACCEPT -m comment --comment "DOWNLOAD-UDP $LOCAL_PORT->$REMOTE_IP"
    fi
    save_iptables
}

# 注释形如 "UPLOAD 443->..."。端口号前必须带空格并按固定字符串匹配：
# 只用 "443->" 会同时命中 8443、14443，把别的端口的规则一起列出、删除
port_rules () {
    grep -F -- " $LOCAL_PORT->"
}

list () {
    $SUDO iptables -nxvL | port_rules
    $SUDO iptables -t nat -nxvL | port_rules
    $SUDO ip6tables -nxvL | port_rules
    $SUDO ip6tables -t nat -nxvL | port_rules
}

list_all () {
    # 读不到规则时必须报错：空结果会被面板当成“计数规则全丢了”
    $SUDO iptables -nxvL > /dev/null || { echo "Failed to read iptables rules" >&2; exit 1; }
    $SUDO iptables -nxvL INPUT | grep '\/\*.*\*\/$'
    $SUDO iptables -nxvL FORWARD | grep '\/\*.*\*\/$'
    $SUDO iptables -nxvL OUTPUT | grep '\/\*.*\*\/$'
    $SUDO ip6tables -nxvL INPUT | grep '\/\*.*\*\/$'
    $SUDO ip6tables -nxvL FORWARD | grep '\/\*.*\*\/$'
    $SUDO ip6tables -nxvL OUTPUT | grep '\/\*.*\*\/$'
    save_iptables
}

list_all_services () {
    [[ $IS_SYSTEMD -ne 1 ]] && return 0
    AURORA_SERVICES=$(find /etc/systemd/system/multi-user.target.wants -maxdepth 1 -type l -regex ".*/aurora@[0-9]+\.service" -exec basename {} \;)
    for AURORA_SERVICE in $AURORA_SERVICES; do
        systemctl is-active $AURORA_SERVICE > /dev/null 2>&1 && echo -e "$AURORA_SERVICE $(grep -Eo "^ExecStart=.*" /etc/systemd/system/multi-user.target.wants/$AURORA_SERVICE)"
    done
}

reset () {
    for IPT in iptables ip6tables; do
        for CHAIN in INPUT OUTPUT FORWARD; do
            $SUDO $IPT -nL $CHAIN --line-numbers | port_rules | awk '{print $1}' | xargs -I{} $SUDO $IPT -Z $CHAIN {}
        done
    done
}

delete_from () {
    # $1: iptables / ip6tables；$2: 表
    while [[ -n "$($SUDO $1 -t $2 -S | port_rules)" ]]
    do
        $SUDO $1 -t $2 -S | port_rules | awk -v CMD="$SUDO$1 -t $2 -D " '{$1=""; system(CMD $0)}'
    done
}

delete () {
    # 读不到规则时 -S 的输出为空，会被当成“已经删干净”，所以先确认能读
    $SUDO iptables -S > /dev/null || { echo "Failed to read iptables rules" >&2; exit 1; }
    delete_from iptables filter
    delete_from ip6tables filter
    delete_from iptables nat
    delete_from ip6tables nat
    save_iptables
}

# 定时任务：本机 IP 变化后更新 SNAT 规则。原地址仍在本机上就不动
check () {
    LOCAL_IPS=$(local_ips)
    [[ -z $LOCAL_IPS ]] && echo "No valid interface ipv4 addresses found" && exit 1
    SNAT_RULES=$($SUDO iptables -t nat -nL POSTROUTING --line-number | grep -E "BACKWARD [[:digit:]]+->" | awk '{ printf("%s:%s:%s:%s\n", $11,$13,$1,$3); }')
    for SNAT_RULE in $SNAT_RULES; do
        OUTIP=$(echo $SNAT_RULE | awk -F : '{print $4}')
        if [[ -n $OUTIP ]] && ! grep -qxF -- "$OUTIP" <<< "$LOCAL_IPS"; then
            LOCAL_PORT=$(echo $SNAT_RULE | awk -F '->' '{print $1}')
            REMOTE_IP=$(echo $SNAT_RULE | awk -F '->|:' '{print $2}')
            REMOTE_PORT=$(echo $SNAT_RULE | awk -F '->|:| ' '{print $3}')
            IPT_NUM=$(echo $SNAT_RULE | awk -F '->|:| ' '{print $6}')
            TYPE=$(echo $SNAT_RULE | awk -F '->|:| ' '{print $7}')
            INET=$(snat_ip "$REMOTE_IP")
            if [[ -n $INET && -n $LOCAL_PORT && -n $REMOTE_IP && -n $REMOTE_PORT && -n $IPT_NUM && -n $TYPE ]]; then
                $SUDO iptables -t nat -R POSTROUTING $IPT_NUM -d $REMOTE_IP -p $TYPE --dport $REMOTE_PORT -j SNAT --to-source $INET -m comment --comment "BACKWARD $LOCAL_PORT->$REMOTE_IP:$REMOTE_PORT"
            fi
        fi
    done
}

for i in "$@"
do
case $i in
    -t=*|--type=*)
    TYPE="${i#*=}"
    shift
    ;;
    -v=*|--version=*)
    IP_VERSION="${i#*=}"
    shift
    ;;
esac
done

if [[ ! $TYPE == "ALL" && ! $TYPE == "TCP" && ! $TYPE == "UDP" ]]
then
    echo "Unsupported forward type: $TYPE" && exit 1
fi
if [[ ! $IP_VERSION == "4" && ! $IP_VERSION == "6" ]]
then
    echo "Unsupported forward version: $IP_VERSION" && exit 1
fi

[[ -n $1 ]] && OPERATION=$1
[[ -z $OPERATION ]] && echo "No operation specified" && exit 1
[[ -n $2 ]] && LOCAL_PORT=$2
[[ $OPERATION != "list_all" && $OPERATION != "list_rules" && "$OPERATION" != "check" && ($LOCAL_PORT -ge 65536 || $LOCAL_PORT -lt 0) ]] && \
echo "Unknow local port for operation $OPERATION" && exit 1
[[ -n $3 ]] && REMOTE_IP=$3
[[ $OPERATION == "forward" && -z $REMOTE_IP ]] && echo "Unknow remote ip for operation $OPERATION" && exit 1
[[ -n $4 ]] && REMOTE_PORT=$4
[[ $OPERATION == "forward" && ($REMOTE_PORT -ge 65536 || $REMOTE_PORT -lt 0) ]] && \
echo "Unknow remote port for operation $OPERATION" && exit 1

check_system
install_iptables
install_ip6tables
check_ipt_service
check_ipt6_service
check_ipt_timer
if [[ $OPERATION == "forward" ]]; then
    # 先确认能拿到源地址再动现有规则（list 的计数会被面板累加，此后失败会重复计数）
    if [[ $IP_VERSION == "4" ]]; then
        install_ip
        INET=$(snat_ip "$REMOTE_IP")
        [[ -z $INET ]] && INET=$(local_ips | head -n 1)
        [[ -z $INET ]] && echo "No valid interface ipv4 addresses found" && exit 1
    fi
    # for ipt/app -> ipt traffic get
    list
    delete
    delete_service
    forward
# for app port traffic monitor
elif [[ $OPERATION == "monitor" ]]; then
    # for ipt/app -> ipt traffic get
    list
    delete
    monitor
# for clean port traffic get
elif [[ $OPERATION == "list" ]]; then
    list
# for traffic schedule task
elif [[ $OPERATION == "list_all" ]]; then
    list_all
elif [[ $OPERATION == "list_rules" ]]; then
    list_all_services
elif [[ $OPERATION == "delete_service" ]]; then
    delete_service
    # 没停掉就报错，由面板稍后重试
    if [[ $IS_SYSTEMD -eq 1 ]] && systemctl is-active --quiet "aurora@${LOCAL_PORT}.service"; then
        echo "aurora@${LOCAL_PORT}.service is still running" >&2
        exit 1
    fi
elif [[ $OPERATION == "delete" ]]; then
    delete
elif [[ $OPERATION == "reset" ]]; then
    reset
elif [ $OPERATION == "check" ]; then
    install_ip
    check
else
    echo "Unrecognized command: $OPERATION"
    exit 1
fi
exit 0
