# VPN 容器：WireGuard + AdGuard Home + App 裝置註冊服務 + nftables 防火牆 + 每日威脅情資同步
# AdGuard Home 的程式直接取自官方映像（固定版本；官方映像是多架構，x86_64 與 ARM 筆電都能 build）
ARG AGH_VERSION=v0.107.79
FROM adguard/adguardhome:${AGH_VERSION} AS agh

FROM alpine:3.22
RUN apk add --no-cache \
      bash tini iproute2 nftables wireguard-tools wireguard-go \
      python3 curl bind-tools ca-certificates
COPY --from=agh /opt/adguardhome/AdGuardHome /opt/adguardhome/AdGuardHome
COPY entrypoint.sh vpn-ctl common.sh firewall.sh enroll-service.py /usr/local/lib/zf/
# Windows 的 Git 若把換行轉成 CRLF，腳本會跑不起來；這裡一律轉回 LF
RUN sed -i 's/\r$//' /usr/local/lib/zf/* \
    && chmod 0755 /usr/local/lib/zf/entrypoint.sh /usr/local/lib/zf/vpn-ctl \
    && ln -s /usr/local/lib/zf/vpn-ctl /usr/local/bin/vpn-ctl \
    && mkdir -p /etc/zerofraud
COPY blocklist.txt /etc/zerofraud/blocklist.txt
VOLUME ["/etc/wireguard", "/var/lib/adguardhome"]
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/lib/zf/entrypoint.sh"]
