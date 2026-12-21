# Clash Verge (TUN 模式) 配合 FRDP P2P 直连配置指南

当主控端或被控端 Windows 电脑运行 **Clash Verge（Mihomo / Meta TUN 虚拟网卡模式）** 时，若未做正确分流与 NAT 配置，可能导致 FRDP 的 STUN 探测超时、解析到 Fake-IP，或因为“STUN 走物理网卡、P2P 对端走 TUN 网卡”产生端口映射错位，进而回退到公网加密中转（`stcp`）。

本文介绍如何在 Clash Verge 中通过 **全局扩展脚本** 一步覆写配置，确保 FRDP（含公网机一步部署的**自建 STUN 服务**）稳定建立 P2P 直连（`xtcp`）。

---

## 一、核心原则（防踩坑说明）

1. **进程与中转地址强制直连（`DIRECT`）**：
   - 将 `frdp-engine.exe`、公网中转服务器 IP（含同机自建 STUN）及备用公共 STUN 域名加入最高优先级 `DIRECT` 规则，并开启 `find-process-mode: strict`。
2. **避免 Fake-IP 劫持 STUN 域名**：
   - 将 `+.stun.*` 与 `stun.miwifi.com` 加入 `dns.fake-ip-filter`，防止域名被解析为 `198.18.x.x` 假地址。
3. **开启 Full Cone / Endpoint-Independent NAT（EIM）**：
   - 设置 `tun.endpoint-independent-nat: true`，保证同一个 UDP 套接字访问不同外网目标时保持一致的出口映射端口。
4. **切勿将公网中转 / 自建 STUN IP 单独加入 `tun.route-exclude-address`**（前提：该中转机不是你的 Clash 代理节点）：
   - **原因**：家庭/办公宽带的远端对端公网 IP 会动态变化，P2P 流量会经过 `Meta` TUN 的 `DIRECT` 规则发出；如果单独把中转机/自建 STUN IP 排除出 TUN，同一个打洞 UDP Socket 访问自建 STUN 会直接走物理网卡（映射端口 A），而向远端对端发打洞包却走 `Meta` TUN（由代理内核另开映射端口 B），造成 **STUN 上报端口与实际打洞端口不一致**，严重降低 P2P 成功率。
   - **正确做法**：不要在 `route-exclude-address` 中单独排除中转机 IP，而是统一由 `Meta` TUN 的 `DIRECT` 规则 + `endpoint-independent-nat: true` 承载，使自建 STUN 与对端 P2P 走完全一致的出口路径和端口映射。

---

## 二、Clash Verge 全局扩展脚本覆写步骤

> **注意**：请勿直接手工修改 Clash Verge 运行时生成的 `clash-verge.yaml`，该文件在切换或更新订阅时会被自动覆盖。请通过界面中的「全局扩展脚本」生效。

1. 打开 **Clash Verge**，在左侧导航栏点击 **「订阅」**（Profiles）。
2. 在页面中找到 **「全局扩展脚本」**（Global Extend Script），右键点击选择 **「编辑」**。
3. 粘贴以下完整脚本，并将第 2 行的 `relayIp` 替换为你的公网中转服务器真实 IP：

```javascript
function main(config) {
  const relayIp = "203.0.113.10"; // 替换为你的公网中转服务器 IP

  // 1. 在规则最前方插入 FRDP 直连规则（确保优先级高于所有代理规则）
  const frdpRules = [
    "PROCESS-NAME,frdp-engine.exe,DIRECT",
    "DOMAIN,stun.miwifi.com,DIRECT",
    `IP-CIDR,${relayIp}/32,DIRECT,no-resolve`,
  ];
  config.rules = frdpRules.concat(config.rules || []);

  // 2. 确保进程匹配已开启（否则 PROCESS-NAME 规则不生效）
  if (config["find-process-mode"] === "off") {
    config["find-process-mode"] = "strict";
  }

  // 3. TUN + Fake-IP 防踩坑：避免 STUN 域名被解析成 198.18.x.x 假 IP
  config.dns = config.dns || {};
  const filters = config.dns["fake-ip-filter"] || [];
  for (const domain of ["stun.miwifi.com", "+.stun.*"]) {
    if (!filters.includes(domain)) filters.push(domain);
  }
  config.dns["fake-ip-filter"] = filters;

  // 4. TUN 模式优化：开启 Endpoint-Independent NAT（Full Cone），
  //    并确保不将中转/自建 STUN IP 单独排除出 TUN，避免 STUN 与 P2P 对端分路导致端口错位
  config.tun = config.tun || {};
  config.tun["endpoint-independent-nat"] = true;
  if (Array.isArray(config.tun["route-exclude-address"])) {
    const relayCidr = `${relayIp}/32`;
    config.tun["route-exclude-address"] = config.tun["route-exclude-address"].filter(
      (cidr) => cidr !== relayCidr
    );
  }

  return config;
}
```

4. 点击 **「保存」**，Clash Verge 会自动重新合成配置并热重载内核（期间网络可能短暂波动约 1 秒）。
5. 如果**主控端和被控端两台 Windows 电脑**都开启了 Clash Verge TUN 模式，请在**两端**都按相同步骤配置该全局扩展脚本。

---

## 三、自建 STUN 完整启用核对清单

完成 Clash Verge 覆写后，按以下顺序核对即可让两端全面启用公网中转机自建 STUN：

1. **云厂商安全组放行端口**：
   - 中转控制端口：默认 **`7100/tcp`**、**`7100/udp`**；
   - 自建 STUN 双端口：默认 **`7101/udp`**、**`7102/udp`**（若自定义了中转端口，则为紧随其后的两个空闲 UDP 端口）。
2. **公网中转一步部署**：
   - 在 FRDP「本机与部署」第 1 步点击 **「一键部署中转与 STUN」**（已在同节点部署过时直接重部署会自动保留原有认证 Token，不导致远端失联）。
   - 部署后点击 **「检测连通性」**，确认 `TCP`、`QUIC`、`STUN`（双端口）三项均为 **✓ 通过**。
3. **刷新两端被控端与主控端配置**：
   - **被控端**：在 FRDP「本机与部署」第 2 步点击 **「更新本机配置」**，使后台服务 `FRDPHostService` 切换到 `<中转IP>:7101`。
     > 若你当前正通过远程桌面操作该电脑，点击「更新本机配置」会重启 `FRDPHostService`，导致远程桌面**闪断约 3–5 秒**，重新连接即可恢复。
   - **主控端**：在 FRDP「远程桌面」列表中编辑对应远端主机（或重新导入更新后的 `frdp://v1.` 加密连接码），确认其 STUN 服务器地址已更新为 `<中转IP>:7101`。

---

## 四、如何验证已达到预期效果

1. 发起远程连接后，查看 FRDP 界面顶部或侧边栏状态徽标显示 **「P2P 直连 · 低延迟」**。
2. 在 FRDP 左侧 **「运行日志」** 中应能看到类似关键记录（耗时通常在百毫秒级）：
   - `nathole prepare success, nat type: EasyNAT, behavior: BehaviorNoChange`
   - `establishing nat hole connection successful, sid [...], remoteAddr [...]`
3. 在被控端「本机与部署」的「远程控制状态」卡片中，活动会话的接入方式应显示为 **P2P 直连**。
