#!/bin/bash

# 用法：tc.sh [-e=<出方向速率>] [-i=<入方向速率>] <端口>；不给速率表示取消该方向的限速
SUDO=$(if [ $(id -u $whoami) -gt 0 ]; then echo "sudo "; fi)
# 多条默认路由时只取第一条（内核按优先级排序）
IFACE=$(ip route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
IFB=ifb0
EGRESS_SPEED=""
INGRESS_SPEED=""
# 任何一步失败都要反映到退出码，面板据此重试
FAILED=0

function check_egress {
    if [[ ! $($SUDO tc qdisc show dev $IFACE | grep '^qdisc htb 1:') ]]; then
        $SUDO tc qdisc add dev $IFACE root handle 1: htb default 0 || FAILED=1
    fi
}

function check_ingress {
    if ! ip link show $IFB > /dev/null 2>&1; then
        $SUDO modprobe ifb numifbs=1
        ip link show $IFB > /dev/null 2>&1 || $SUDO ip link add $IFB type ifb || FAILED=1
    fi
    $SUDO ip link set dev $IFB up || FAILED=1
    if [[ ! $($SUDO tc qdisc show dev $IFB | grep '^qdisc htb 2:') ]]; then
        $SUDO tc qdisc add dev $IFB root handle 2: htb default 0 || FAILED=1
    fi
    if [[ ! $($SUDO tc qdisc show dev $IFACE | grep '^qdisc ingress ffff:') ]]; then
        $SUDO tc qdisc add dev $IFACE handle ffff: ingress || FAILED=1
    fi
    if [[ ! $($SUDO tc filter show dev $IFACE parent ffff:) ]]; then
        $SUDO tc filter add dev $IFACE parent ffff: protocol ip u32 match u32 0 0 action mirred egress redirect dev $IFB || FAILED=1
    fi
}

# $1: 网卡；$2: 句柄号。匹配时编号后面必须有空格，否则 80 会命中 8080
function remove_limit {
    if [[ $($SUDO tc filter show dev $1 2>/dev/null | grep "^filter parent $2:.*pref $PORT ") ]]; then
        $SUDO tc filter del dev $1 parent $2: prio $PORT || FAILED=1
    fi
    if [[ $($SUDO tc class show dev $1 2>/dev/null | grep "^class htb $2:$PORT_ID ") ]]; then
        $SUDO tc class del dev $1 classid $2:$PORT_ID || FAILED=1
    fi
}

# $1: 网卡；$2: 句柄号；$3: 速率；$4: 匹配方向（sport / dport）
function add_limit {
    remove_limit $1 $2
    $SUDO tc class add dev $1 parent $2: classid $2:$PORT_ID htb rate $3 ceil $3 || FAILED=1
    $SUDO tc filter add dev $1 parent $2: prio $PORT u32 match ip $4 $PORT 0xffff flowid $2:$PORT_ID || FAILED=1
}

for i in "$@"
do
case $i in
    -e=*|--egress=*)
    EGRESS_SPEED="${i#*=}"
    shift
    ;;
    -i=*|--ingress=*)
    INGRESS_SPEED="${i#*=}"
    shift
    ;;
esac
done

PORT=$1
[[ ! $PORT =~ ^[0-9]+$ ]] && echo "No PORT specified!" && exit 1
[[ -z $IFACE ]] && echo "No default route interface found!" && exit 1
PORT_ID=$(printf "%x" $PORT)

if [[ $EGRESS_SPEED ]]; then
    check_egress
    add_limit $IFACE 1 $EGRESS_SPEED sport
else
    remove_limit $IFACE 1
fi
if [[ $INGRESS_SPEED ]]; then
    check_ingress
    add_limit $IFB 2 $INGRESS_SPEED dport
else
    remove_limit $IFB 2
fi
exit $FAILED
