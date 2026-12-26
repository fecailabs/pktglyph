local here = (arg and arg[0] or ""):match("(.*/)") or "./"
local h = dofile(here .. "helper.lua")
package.path = here .. "../lib/?.lua;" .. package.path
local hexio = require "hexio"
local mqtt = require "mqtt"

local function fsize(fields, name)
  for _, f in ipairs(fields) do
    if f.name == name then
      return f.size
    end
  end
  return nil
end

local function pubframe(varint, topic, payload)
  return "\x30" .. varint .. string.char(#topic // 256, #topic % 256) .. topic .. payload
end

local conn = mqtt.decode(hexio.fromhex("101100044d5154540402003c00056d79696f74"))
h.eq(h.sequence(conn),
  "mqtt.type=1;mqtt.type_name=CONNECT;mqtt.flags=0;mqtt.remaining_length=17;mqtt.protocol_name=MQTT;"
  .. "mqtt.protocol_level=4;mqtt.clean_session=1;mqtt.will_flag=0;mqtt.username_flag=0;"
  .. "mqtt.password_flag=0;mqtt.keep_alive=60;mqtt.client_id=myiot",
  "CONNECT exact field order and values")
h.eq(conn[5].size, 6, "protocol name field size")
h.eq(conn[12].size, 7, "client id field size")

local full = mqtt.decode(hexio.fromhex(
  "102600044d51545404ce001e00056d79696f740003642f6f0002676f000573636164610003707731"))
h.eq(h.field(full, "mqtt.will_topic", "full CONNECT"), "d/o", "will topic")
h.eq(h.field(full, "mqtt.will_payload", "full CONNECT"), "go", "will payload")
h.eq(h.field(full, "mqtt.username", "full CONNECT"), "scada", "username")
h.eq(h.field(full, "mqtt.password", "full CONNECT"), "pw1", "password")
h.eq(h.field(full, "mqtt.will_qos", "full CONNECT"), 1, "will qos flag")
h.eq(h.field(full, "mqtt.keep_alive", "full CONNECT"), 30, "keep alive")

local pub = mqtt.decode(hexio.fromhex("3012000c73656e736f72732f74656d7032312e35"))
h.eq(h.sequence(pub),
  "mqtt.type=3;mqtt.type_name=PUBLISH;mqtt.flags=0;mqtt.remaining_length=18;mqtt.dup=0;"
  .. "mqtt.qos=0;mqtt.retain=0;mqtt.topic=sensors/temp;mqtt.payload=21.5;mqtt.payload_length=4",
  "PUBLISH exact field order and values")

local sub = mqtt.decode(hexio.fromhex("8216000100056963732f23010009646174612f74656d7000"))
h.eq(h.field(sub, "mqtt.filter_0", "SUBSCRIBE"), "ics/#", "first filter")
h.eq(h.field(sub, "mqtt.qos_0", "SUBSCRIBE"), 1, "first filter qos")
h.eq(h.field(sub, "mqtt.filter_1", "SUBSCRIBE"), "data/temp", "second filter")
h.eq(h.field(sub, "mqtt.qos_1", "SUBSCRIBE"), 0, "second filter qos")

local v0 = mqtt.decode(hexio.fromhex("c000"))
h.eq(h.field(v0, "mqtt.remaining_length", "varint 0"), 0, "varint 0 value")
h.eq(fsize(v0, "mqtt.remaining_length"), 1, "varint 0 byte count")
local v127 = mqtt.decode(pubframe("\x7f", "t", string.rep("A", 124)))
h.eq(h.field(v127, "mqtt.remaining_length", "varint 127"), 127, "varint 127 value")
h.eq(fsize(v127, "mqtt.remaining_length"), 1, "varint 127 byte count")
local v128 = mqtt.decode(pubframe("\x80\x01", "t", string.rep("A", 125)))
h.eq(h.field(v128, "mqtt.remaining_length", "varint 128"), 128, "varint 128 value")
h.eq(fsize(v128, "mqtt.remaining_length"), 2, "varint 128 byte count")
local v300 = mqtt.decode(pubframe("\xac\x02", "t", string.rep("A", 297)))
h.eq(h.field(v300, "mqtt.remaining_length", "varint 300"), 300, "varint 300 value")
h.eq(fsize(v300, "mqtt.remaining_length"), 2, "varint 300 byte count")

local disc = mqtt.decode(hexio.fromhex("e000"))
h.eq(h.field(disc, "mqtt.type_name", "DISCONNECT"), "DISCONNECT", "disconnect type name")
local ping = mqtt.decode(hexio.fromhex("c000"))
h.eq(h.field(ping, "mqtt.type_name", "PINGREQ"), "PINGREQ", "pingreq type name")

local ack = mqtt.decode(hexio.fromhex("20020100"))
h.eq(h.field(ack, "mqtt.session_present", "CONNACK"), 1, "connack session present")
h.eq(h.field(ack, "mqtt.return_name", "CONNACK"), "connection accepted", "connack return name")
local puback = mqtt.decode(hexio.fromhex("4002000a"))
h.eq(h.field(puback, "mqtt.packet_id", "PUBACK"), 10, "puback packet id")

local unk = mqtt.decode(hexio.fromhex("f003aabbcc"))
h.eq(h.field(unk, "mqtt.type_name", "unknown type"), "unknown type 15", "unknown type graceful")
h.eq(h.field(unk, "mqtt.body", "unknown type"), "aabbcc", "unknown type raw body")

local v, e = mqtt.decode("\x30\xff\xff\xff\xff\x00")
h.nilerr(v, e, "remaining length varint exceeds 4 bytes", "overlong varint rejected")
v, e = mqtt.decode("\x30\xff")
h.nilerr(v, e, "truncated remaining length varint", "cut varint rejected")
v, e = mqtt.decode(hexio.fromhex("3005000174"))
h.nilerr(v, e, "remaining length 5 does not match body size 3", "length mismatch rejected")
v, e = mqtt.decode(hexio.fromhex("360400026162"))
h.nilerr(v, e, "PUBLISH QoS 3 is not allowed", "qos 3 rejected")
v, e = mqtt.decode(hexio.fromhex("3004000a7474"))
h.nilerr(v, e, "truncated PUBLISH topic", "truncated topic rejected")
v, e = mqtt.decode(hexio.fromhex("800700010002616200"))
h.nilerr(v, e, "SUBSCRIBE flags must be 0x2", "subscribe flag violation rejected")
v, e = mqtt.decode(hexio.fromhex("100c00044d5154540403003c0000"))
h.nilerr(v, e, "CONNECT reserved flag bit is set", "reserved flag rejected")
v, e = mqtt.decode(hexio.fromhex("100c00044d5154540408003c0000"))
h.nilerr(v, e, "will QoS is set without will flag", "will qos violation rejected")
v, e = mqtt.decode(hexio.fromhex("101200044d5154540402003c00056d79696f74ff"))
h.nilerr(v, e, "trailing bytes after CONNECT body", "connect trailing bytes rejected")
v, e = mqtt.decode(7)
h.nilerr(v, e, "payload is not a byte string", "type check")

h.done("mqtttest")
