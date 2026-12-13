# Custom Outbounds

## Quick Example

```json
{
  "custom_outbounds": [
    {
      "tag": "warp",
      "protocol": "wireguard",
      "settings": {
        "peers": [{"address": "162.159.195.1"}],
        "private_key": "aMzA..."
      }
    },
    {
      "tag": "us-proxy",
      "protocol": "socks",
      "settings": {"servers": [{"address": "1.2.3.4", "port": 1080}]},
      "proxy_tag": "warp"
    }
  ]
}
```

## Supported Protocols

| Protocol | Xray | Sing-box |
|----------|------|----------|
| vmess | ✅ | ✅ |
| vless | ✅ | ✅ |
| trojan | ✅ | ✅ |
| shadowsocks | ✅ | ✅ |
| socks | ✅ | ✅ |
| http | ✅ | ✅ |
| wireguard | ✅ | ✅ |
| tuic | ❌ | ✅ |
| hysteria2 | ❌ | ✅ |
| anytls | ❌ | ✅ |
| naive | ❌ | ✅ |
| mieru | ❌ | ✅ |

## Core Fields

| Field | Required | Description |
|-------|----------|-------------|
| `tag` | ✅ | Outbound tag, referenced in routes |
| `protocol` | ✅ | Protocol type |
| `settings` | ✅ | Protocol-specific configuration |
| `proxy_tag` | ❌ | Chain to another outbound by tag. Xray maps this to `streamSettings.sockopt.dialerProxy` and preserves other transport options supplied in `settings.streamSettings`. |

## Xray v26.11.9 compatibility

Native outbound chains use `streamSettings.sockopt.dialerProxy`. Replace old
`proxySettings` entries in static Xray configuration. The panel field `proxy_tag`
continues to work. Xray rejects `h2`, `http` and `quic` as transport names,
`tlsSettings.allowInsecure: true` and Shadowsocks `none` or `plain`. The HTTP
proxy protocol and Hysteria2 are separate from those removed transports.

The default `freedom` outbound restricts private destinations for proxied
traffic such as VLESS. Review routes to internal services before upgrading.
Behind a reverse proxy, configure `sockopt.trustedXForwardedFor` for trusted
proxies if device limits and audits must use forwarded client IPs.

## Best Practices

- **Prefer** `custom_outbounds`: panel-managed, cross-kernel compatible
- **Use** `kernel.custom_outbound` only: when native fields are needed
