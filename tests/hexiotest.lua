local here = (arg and arg[0] or ""):match("(.*/)") or "./"
local h = dofile(here .. "helper.lua")
package.path = here .. "../lib/?.lua;" .. package.path
local hexio = require "hexio"

h.eq(hexio.tohex(hexio.fromhex("0001000000060103006b0003")), "0001000000060103006b0003", "round trip")
h.eq(hexio.fromhex("00 01 : 02"), "\0\1\2", "space and colon separators ignored")
h.eq(hexio.fromhex(""), "", "empty hex string")
h.eq(hexio.fromhex("DEADBEEF"), "\xDE\xAD\xBE\xEF", "uppercase hex accepted")
h.eq(hexio.tohex(""), "", "tohex empty byte string")
h.eq(hexio.tohex("\255\x0a\xB0"), "ff0ab0", "tohex lowercase output")
h.eq(hexio.u16("\x1a\x2b", 1), 6699, "u16 big endian")
h.eq(hexio.u8("\x83", 1), 131, "u8 read")
h.eq(hexio.range("abcdef", 2, 3), "bcd", "range slice with one-based offsets")

local v, e = hexio.fromhex("abc")
h.nilerr(v, e, "odd number of hex digits", "odd digit count rejected")
v, e = hexio.fromhex("zz")
h.nilerr(v, e, "invalid hex digit", "bad digit rejected")
v, e = hexio.fromhex(42)
h.nilerr(v, e, "fromhex expects", "fromhex type check")
v, e = hexio.tohex(5)
h.nilerr(v, e, "tohex expects", "tohex type check")

h.done("hexiotest")
