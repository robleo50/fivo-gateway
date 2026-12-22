# Global scripts, configuration map, code template and library as XML and JSON, Mirth 4.5.2

RECORDED on 2026-12-21 from a local, throwaway container of `nextgenhealthcare/connect:4.5.2` with
default JVM options (removed after the recording). Everything in them is made up: no real name,
host, credential or message. No other engine was contacted.

For each of `global-scripts`, `configuration-map`, `code-template` and `code-template-libraries`:

- `<name>.xml`: the engine's answer with `Accept: application/xml`.
- `<name>.json`: its answer with `Accept: application/json`.

A second container started with `VMOPTIONS=-Dfile.encoding=windows-1252` held the same made-up
texts (U+201C, U+201D, U+0141, U+00E9, U+2013, U+65E5, an emoji): it answered 500 for the JSON form
of every one of these reads and 200 for the XML.

Used by `test/definition-write.test.ts`: the converted XML must equal the JSON byte for byte, and
the JSON written as XML must read back as the same JSON.
