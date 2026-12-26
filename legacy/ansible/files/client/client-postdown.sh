# first parameter should interface name in wich you attached eBPF programs

tc qdisc delete dev $1 clsact

nft --json --handle list ruleset | jq -r "
  .nftables[]
  | select(.rule != null)
  | .rule
  | select(
      .family == \"ip\"
      and .table == \"nat\"
      and .chain == \"POSTROUTING\"
      and (.expr // [] | any(
        .match? != null and
        .match.left.meta.key == \"oifname\" and
        .match.op == \"==\" and
        .match.right == \"wg0\"
      ))
      and (.expr // [] | any(
        has(\"masquerade\")
      ))
    )
  | .handle
" | xargs -r -I {} nft delete rule ip nat POSTROUTING handle {}

ip route flush table 51820

kill -9 $(cat /root/wg-bpf/v5/map.pid)