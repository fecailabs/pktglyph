local here = (arg and arg[0] or ""):match("(.*/)") or "./"
local h = dofile(here .. "helper.lua")
package.path = here .. "../lib/?.lua;" .. package.path
local hexio = require "hexio"
local mbtcp = require "mbtcp"

local req = mbtcp.decode(hexio.fromhex("0001000000060103006b0003"))
h.eq(#req, 8, "request field count")
h.eq(req[1].name, "mbtcp.transaction_id", "request first field name")
h.eq(req[1].value, 1, "request transaction id")
h.eq(req[1].size, 2, "request transaction id size")
h.eq(req[2].value, 0, "request protocol id")
h.eq(req[3].value, 6, "request mbap length")
h.eq(req[4].value, 1, "request unit id")
h.eq(req[5].value, 3, "request function code")
h.eq(h.field(req, "mbtcp.function_name", "request"), "read holding registers", "request function name value")
h.eq(h.field(req, "mbtcp.starting_address", "request"), 107, "request starting address")
h.eq(h.field(req, "mbtcp.quantity", "request"), 3, "request quantity")
h.eq(req[7].size, 2, "request starting address size")

local resp = mbtcp.decode(hexio.fromhex("000100000009010306022b000000c8"))
h.eq(#resp, 11, "response field count")
h.eq(h.sequence(resp),
  "mbtcp.transaction_id=1;mbtcp.protocol_id=0;mbtcp.length=9;mbtcp.unit_id=1;mbtcp.function_code=3;"
  .. "mbtcp.function_name=read holding registers;mbtcp.byte_count=6;mbtcp.register_count=3;"
  .. "mbtcp.register_0=555;mbtcp.register_1=0;mbtcp.register_2=200",
  "response exact field order and values")
h.eq(resp[9].size, 2, "register field size")
h.eq(resp[9].value, 555, "first register raw value")

local exc = mbtcp.decode(hexio.fromhex("000100000003018302"))
h.eq(#exc, 8, "exception field count")
h.eq(h.sequence(exc),
  "mbtcp.transaction_id=1;mbtcp.protocol_id=0;mbtcp.length=3;mbtcp.unit_id=1;mbtcp.function_code=131;"
  .. "mbtcp.function_name=exception: read holding registers;mbtcp.exception_code=2;"
  .. "mbtcp.exception_message=illegal data address",
  "exception exact field order and mapped message")

local coils = mbtcp.decode(hexio.fromhex("00020000000401010105"))
h.eq(h.field(coils, "mbtcp.coil_0", "coil response"), 1, "coil bit 0")
h.eq(h.field(coils, "mbtcp.coil_1", "coil response"), 0, "coil bit 1")
h.eq(h.field(coils, "mbtcp.coil_2", "coil response"), 1, "coil bit 2")
h.eq(h.field(coils, "mbtcp.coil_count", "coil response"), 8, "coil count")

local single = mbtcp.decode(hexio.fromhex("00030000000601050001ff00"))
h.eq(h.field(single, "mbtcp.coil_state", "fc5"), "on", "fc5 coil on state")
h.eq(h.field(single, "mbtcp.address", "fc5"), 1, "fc5 address")

local single_reg = mbtcp.decode(hexio.fromhex("0002000000060106000a0bb8"))
h.eq(h.field(single_reg, "mbtcp.register_value", "fc6"), 3000, "fc6 register value")

local wmc = mbtcp.decode(hexio.fromhex("000400000009010f0013000a02ff03"))
h.eq(h.field(wmc, "mbtcp.quantity", "fc15"), 10, "fc15 quantity")
h.eq(h.field(wmc, "mbtcp.byte_count", "fc15"), 2, "fc15 byte count")
h.eq(h.field(wmc, "mbtcp.coil_bytes", "fc15"), "ff03", "fc15 coil bytes")

local wmr = mbtcp.decode(hexio.fromhex("00050000000b01100001000204000a0bb8"))
h.eq(h.field(wmr, "mbtcp.register_0", "fc16"), 10, "fc16 first register")
h.eq(h.field(wmr, "mbtcp.register_1", "fc16"), 3000, "fc16 second register")

local v, e = mbtcp.decode(hexio.fromhex("000100000006"))
h.nilerr(v, e, "payload too short for MBAP header", "truncated header rejected")
v, e = mbtcp.decode(hexio.fromhex("000100000006010300"))
h.nilerr(v, e, "MBAP length 6 does not match payload size", "truncated body rejected")
v, e = mbtcp.decode(hexio.fromhex("0001000500060103006b0003"))
h.nilerr(v, e, "protocol id 5 is not modbus", "bad protocol id rejected")
v, e = mbtcp.decode(hexio.fromhex("000100000006010300000000"))
h.nilerr(v, e, "quantity 0 out of range", "zero quantity rejected")
v, e = mbtcp.decode(hexio.fromhex("000100000009010306022b000000c8ff"))
h.nilerr(v, e, "does not match payload size", "trailing byte after ADU rejected")
v, e = mbtcp.decode(hexio.fromhex("000100000004018302aa"))
h.nilerr(v, e, "trailing bytes after exception PDU", "trailing exception byte rejected")
v, e = mbtcp.decode(5)
h.nilerr(v, e, "payload is not a byte string", "type check")

h.done("modbustest")
