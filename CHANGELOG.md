# Changelog

## 0.1.0

Initial release.

- lib/hexio.lua: hex string to byte string conversion with separators tolerance, big-endian u8/u16 readers, byte range slices.
- lib/mbtcp.lua: Modbus/TCP dissector. MBAP header fields, function codes 1-6, 15, 16 request and response forms, register and coil extraction, exception codes 0x80+ mapped to messages.
- lib/mqtt.lua: MQTT 3.1.1 dissector. Fixed header and remaining length varint, CONNECT full field walk, CONNACK return codes, PUBLISH topic/payload with QoS validation, SUBSCRIBE/UNSUBSCRIBE filters, PUBACK family, PINGREQ/PINGRESP/DISCONNECT, graceful unknown types.
- lib/coap.lua: CoAP RFC 7252 dissector. Header, token, method and response code registries, option walker with extended delta/length nibbles, Uri-Path/Uri-Query/Content-Format decode, payload marker.
- lib/render.lua: ordered field tables rendered as aligned text or JSON with escaping.
- bin/pktglyph: CLI with `decode` (single hex frame, hex line files, stdin), `--json` output, `list` and `demo` modes.
- tests/runtests.lua runner with hexio, render, modbus, mqtt, coap and CLI test files, 194 assertions on hand-built fixture frames, pure Lua, no tshark at test time.
