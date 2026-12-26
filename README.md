# pktglyph

Protocol dissectors for ICS and IoT wire formats as standalone Lua parsers with tshark glue for
authorised traffic analysis.

pktglyph turns raw TCP/UDP payload bytes into an ordered field table: every decoded element is a
`{name, value, size}` record, so captures from Modbus/TCP PLC sessions, MQTT brokers or CoAP
device fleets can be inspected, scripted and diffed without Wireshark running. Everything is pure
Lua 5.4; decoding never touches libpcap, tshark or the network. Malformed frames return `nil` plus
a precise error string instead of throwing, which makes the parsers safe to point at hostile or
half-corrupted captures during offensive-security engagements.

## Dissectors

| Dissector | Wire format | Coverage |
|-----------|-------------|----------|
| `modbus` | Modbus/TCP (MBAP + PDU) | Transaction, protocol id, length and unit id header; function codes 1, 2, 3, 4, 5, 6, 15, 16 in request and response forms; register, coil and byte-count extraction; exception codes 0x80+ mapped to messages (illegal data address, server device failure, gateway path unavailable, ...) |
| `mqtt` | MQTT 3.1.1 | Fixed header type and flags; remaining length varint (1-4 bytes, 0/127/128/300 boundaries); CONNECT protocol name, level, flags, keep-alive, client id, will topic/payload, username, password; CONNACK return codes; PUBLISH topic, QoS, packet id, payload; SUBSCRIBE/UNSUBSCRIBE filter lists; PUBACK family packet ids; PINGREQ/PINGRESP/DISCONNECT; unknown types decoded gracefully as raw body |
| `coap` | CoAP (RFC 7252) | Version, type, token length, message id, token; method codes 0.01-0.07 (GET, POST, PUT, DELETE, ...) and response classes 2/4/5 (2.05 Content, 4.04 Not Found, 5.03 Service Unavailable, ...); full option walker with extended delta and length nibbles; Uri-Path, Uri-Query, Content-Format, Accept, Size2 and other registry options; payload marker and payload |

## Install

```bash
git clone https://github.com/fecailabs/pktglyph && cd pktglyph
lua5.4 bin/pktglyph -h
```

Requires Lua 5.4. Nothing else.

## CLI usage

Decode a single frame from a hex string:

```bash
$ lua5.4 bin/pktglyph decode -p modbus -x 000100000009010306022b000000c8
mbtcp.transaction_id       1                                        2
mbtcp.protocol_id          0                                        2
mbtcp.length               9                                        2
mbtcp.unit_id              1                                        1
mbtcp.function_code        3                                        1
mbtcp.function_name        "read holding registers"                 0
mbtcp.byte_count           6                                        1
mbtcp.register_count       3                                        0
mbtcp.register_0           555                                      2
mbtcp.register_1           0                                        2
mbtcp.register_2           200                                      2
```

Decode a file of hex lines, one packet per line. Each line is decoded independently: a malformed
line is reported with its line number and decoding continues, and the exit code is nonzero if any
frame failed:

```bash
lua5.4 bin/pktglyph decode -p mqtt -f frames.hex
```

Render the same output as JSON:

```bash
lua5.4 bin/pktglyph decode -p mqtt -f frames.hex --json
```

### tshark glue

pktglyph has no capture code by design. Extract payloads with tshark and pipe the hex lines
straight in; `-f -` reads stdin:

```bash
tshark -r plant.pcapng -Y 'tcp.port==502' -T fields -e tcp.payload \
  | lua5.4 bin/pktglyph decode -p modbus -f -

tshark -r broker.pcapng -Y 'mqtt' -T fields -e tcp.payload \
  | lua5.4 bin/pktglyph decode -p mqtt -f - --json
```

Self-verification with built-in fixture frames:

```bash
lua5.4 bin/pktglyph demo
```

Dissector inventory and coverage summary:

```bash
lua5.4 bin/pktglyph list
```

## Library usage

Each parser is a plain Lua module that takes a byte string and returns the ordered field table:

```lua
local hexio = require "hexio"
local mbtcp = require "mbtcp"

local fields, err = mbtcp.decode(hexio.fromhex("0001000000060103006b0003"))
if not fields then
  print(err)
else
  for _, f in ipairs(fields) do
    print(f.name, f.value, f.size)
  end
end
```

Contract:

- `decode(payload)` returns the field list or `nil, err`. Errors are descriptive strings
  (truncation, bad protocol id, invalid varints, out-of-range quantities, reserved nibbles).
- `name` is a dotted field name such as `mqtt.remaining_length`; `value` is a number, string or
  boolean; `size` is the number of wire bytes the field consumed (0 for derived values).
- `render.text(fields)` and `render.json(fields)` produce the CLI output formats;
  `hexio` provides hex/byte-string conversion and big-endian integer readers.

## Layout

```
bin/pktglyph        CLI: decode, list, demo modes
lib/hexio.lua       hex string <-> byte string, u8/u16 readers
lib/mbtcp.lua       Modbus/TCP dissector
lib/mqtt.lua        MQTT 3.1.1 dissector
lib/coap.lua        CoAP dissector
lib/render.lua      field tables to text/json
tests/              pure Lua test suite on hand-built fixture frames
```

## Development

The whole suite is pure Lua on exact hex fixture frames; no tshark or network needed.

```bash
find . -path ./.git -prune -o -name "*.lua" -print0 | xargs -0 -n1 luac5.4 -p
lua5.4 tests/runtests.lua
```

The full run is green before every commit; individual files can be run with
`lua5.4 tests/modbustest.lua` and so on.

## Known limits

- Modbus read direction (request vs response) is inferred from PDU length; a coil response whose
  byte count is exactly 3 is the one ambiguous shape and is decoded as a request.
- MQTT brokers using MQTT 5 property blocks are not decoded; 3.1.1 shapes only.
- CoAP parses version 1 only; other versions are rejected with an error by design.
- No TCP stream reassembly: feed per-packet payloads, as tshark `-e tcp.payload` emits them.

## Scope

pktglyph is for authorised security testing and research. Only use it against systems you own or
are explicitly permitted to assess.

## License

MIT, see [LICENSE](LICENSE).
