local here = (arg and arg[0] or ""):match("(.*/)") or "./"
local h = dofile(here .. "helper.lua")
package.path = here .. "../lib/?.lua;" .. package.path
local hexio = require "hexio"
local coap = require "coap"

local get = coap.decode(hexio.fromhex("42011a2bbeefb773656e736f7273d2040064ff6c697665"))
h.eq(#get, 13, "GET field count")
h.eq(h.sequence(get),
  "coap.version=1;coap.type=Confirmable;coap.tkl=2;coap.code_raw=1;coap.code=0.01;coap.code_name=GET;"
  .. "coap.message_id=6699;coap.token=beef;coap.uri_path=sensors;coap.size2=100;coap.path=sensors;"
  .. "coap.payload=live;coap.payload_length=4",
  "GET exact field order and values")
h.eq(get[8].size, 2, "token field size")
h.eq(get[10].size, 2, "size2 option value size")

local resp = coap.decode(hexio.fromhex("62451a2bbeefc100ff6f6b"))
h.eq(h.sequence(resp),
  "coap.version=1;coap.type=Acknowledgement;coap.tkl=2;coap.code_raw=69;coap.code=2.05;"
  .. "coap.code_name=Content;coap.message_id=6699;coap.token=beef;coap.content_format=0;"
  .. "coap.content_format_name=text/plain;coap.payload=ok;coap.payload_length=2",
  "2.05 Content response exact field order and values")

local multi = coap.decode(hexio.fromhex("40010001b161016243783d31"))
h.eq(h.field(multi, "coap.uri_path", "multi option"), "a", "first uri path segment")
h.eq(h.field(multi, "coap.path", "multi option"), "a/b", "joined uri path")
h.eq(h.field(multi, "coap.query", "multi option"), "x=1", "joined uri query")
h.eq(h.field(multi, "coap.uri_query", "multi option"), "x=1", "raw uri query option")

local empty = coap.decode(hexio.fromhex("60000000"))
h.eq(h.field(empty, "coap.code_name", "EMPTY message"), "EMPTY", "empty code name")
h.eq(h.field(empty, "coap.type", "EMPTY message"), "Acknowledgement", "empty message type")
h.eq(h.field(empty, "coap.message_id", "EMPTY message"), 0, "empty message id")
h.eq(#empty, 7, "empty message field count")

local err404 = coap.decode(hexio.fromhex("60840404"))
h.eq(h.field(err404, "coap.code", "4.04 response"), "4.04", "not found code string")
h.eq(h.field(err404, "coap.code_name", "4.04 response"), "Not Found", "not found name")

local v, e = coap.decode(hexio.fromhex("80010001"))
h.nilerr(v, e, "unsupported version 2", "version 2 rejected")
v, e = coap.decode(hexio.fromhex("44010001aabb"))
h.nilerr(v, e, "truncated token", "truncated token rejected")
v, e = coap.decode(hexio.fromhex("40010001b16171"))
h.nilerr(v, e, "truncated option value", "truncated option value rejected")
v, e = coap.decode(hexio.fromhex("40010001f16100"))
h.nilerr(v, e, "reserved option delta nibble 15", "reserved delta nibble rejected")
v, e = coap.decode(hexio.fromhex("40010001b161bf"))
h.nilerr(v, e, "reserved option length nibble 15", "reserved length nibble rejected")
v, e = coap.decode(hexio.fromhex("4201"))
h.nilerr(v, e, "payload too short for fixed header", "short header rejected")
v, e = coap.decode(9)
h.nilerr(v, e, "payload is not a byte string", "type check")

h.done("coaptest")
