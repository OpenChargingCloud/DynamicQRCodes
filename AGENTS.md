# AGENTS.md

Guidance for AI coding agents working in this repository.
For the project's goals and background see [README.md](README.md).

## What this is

Reference implementations of the TOTP algorithm behind **Dynamic QR-Codes** for
payments at charging stations (EU AFIR, OCPP v2.1). Other vendors check their own
implementations against this code, so **identical output across all
implementations matters more than anything else**.

## Layout

| Path | What it is |
|---|---|
| `TOTP/CSharp/TOTPSharp/` | C# library (`QRCodeTOTPGenerator`), including URL templates |
| `TOTP/CSharp/TOTPSharpCLI/` | Small demo CLI, takes the shared secret as optional argument |
| `TOTP/CSharp/TOTPSharp_Tests/` | NUnit tests |
| `TOTP/JavaScript/` | Node.js library (ES module, `node:crypto`), Mocha/Chai tests |
| `TOTP/JavaScript-Web/` | Browser version (ES module, Web Crypto, therefore `async`) with QR code demo page |
| `TOTP/JavaScript-Local/index.html` | The browser version as one self-contained file that works offline |

`TOTP/JavaScript-Web/QRCodeSVG/` and `crypto-js.min.js` are third-party code. Do not edit them.

## Build and test

Run from the repository root. The C# projects need the .NET 11 SDK, Mocha 12
needs Node.js `^20.19` or `>=22.12`.

```
dotnet test TOTP/CSharp/TOTP.sln
dotnet test TOTP/CSharp/TOTPSharp_Tests/TOTP_Tests.csproj --filter "Name=GenerateTOTP_withLength_Test1"
dotnet build TOTP/CSharp/TOTPSharpCLI/TOTPSharpCLI.csproj

npm --prefix TOTP/JavaScript ci
npm --prefix TOTP/JavaScript test
npm --prefix TOTP/JavaScript test -- --grep "given length"
```

- `dotnet test` on the solution does not build the CLI. Build it separately when
  you change the library's public API.
- There is no CI that runs the tests, so run both suites yourself.
- The browser versions have no automated tests. Both pages check one test vector
  on load and show the result next to "Startup Tests". Serve `JavaScript-Web`
  via HTTP, since ES modules do not load from `file://`.

## The algorithm

1. `slot = floor(unixTimeSeconds / validityTime)`, as 8 bytes **big-endian**
2. `hash = HMAC-SHA256(key = UTF-8(sharedSecret), message = slot)`
3. `offset = hash[31] & 0x0F`
4. `totp[i] = alphabet[hash[(offset + i) % 32] % alphabet.length]`

This is deliberately not RFC 6238: there is no RFC 4226 dynamic truncation, and
the alphabet is larger. Do not "fix" this.

Defaults: validity time 30 seconds, length 12, alphabet `0-9a-zA-Z` in that order.
The shared secret needs at least 16 characters, the alphabet at least 4 unique
ones, and neither may contain whitespace. The TOTP length must be at least 4.

### Shared test vectors

Shared secret `secure!Charging!`, timestamp `2024-05-23T00:23:05Z` (Unix `1716423785`):

| Parameters | Previous | Current | Next | Remaining |
|---|---|---|---|---|
| defaults | `MdPU0jCm5tXz` | `CN63y502maVh` | `dI54vnA25m2h` | 25 s |
| length 23 | `MdPU0jCm5tXzkaPrPj61KwI` | `CN63y502maVhAsv27Sd7JlE` | `dI54vnA25m2hWW3bUcdY13q` | 25 s |
| alphabet `0123456789` | `233045043555` | `894361286613` | `545817627227` | 25 s |
| validity time 60 s | `nTdkiuG6yUyg` | `XJZr0L1DGKn0` | `ft0ONZ62MdMj` | 55 s |

Never change these values to make a test pass. If one no longer matches, the
code is wrong.

## Rules for changes

- Apply every change to the algorithm, the defaults, the validation or the error
  messages to **all four copies**: C#, `JavaScript/TOTP.js`,
  `JavaScript-Web/TOTP.js` and the inline script in `JavaScript-Local/index.html`.
- Add new test vectors to both the C# and the Node.js tests.
- A new implementation in another language goes into its own directory below
  `TOTP/` and must pass all the vectors above.
- Keep the libraries free of runtime dependencies.
- Follow the existing style: aligned parameters and assignments, and in C#
  `#region` blocks, `String`/`UInt32` instead of `string`/`uint`, and parameters
  in PascalCase. New source files get the same Apache 2.0 header as the others.
- Contributions are dual licensed, MIT OR Apache-2.0, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Known differences and pitfalls

- **Timestamp units differ:** `JavaScript/TOTP.js` expects milliseconds,
  `JavaScript-Web` and `JavaScript-Local` expect seconds or a date string. Date
  strings without a time zone, like the value of the timestamp picker, are local
  time.
- **Placeholders are case-sensitive and differ:** C# replaces `{TOTP}`, the
  browser versions replace `{totp}`.
- `JavaScript/index.html` does not work in a browser, because `TOTP.js` imports
  Node's `crypto` module. Use `JavaScript-Web` instead.
- `main` in `JavaScript/package.json` says `totp.js`, but the file is `TOTP.js`.
  This breaks on case-sensitive file systems.
- The C# test `GenerateTOTP_currentTime_Test1` uses the current time and can fail
  in rare cases, when a new slot starts during the test.
- `overrides` in `JavaScript/package.json` lifts two packages above the versions
  Mocha 12.0.3 asks for: `minimatch` (GHSA-g3hv-75wg-m249, GHSA-3924-r96c-gp9w)
  and `glob` (GHSA-qxr8-q827-836c). Remove each one once Mocha itself requires
  minimatch `^11.0.10` or glob `^14.0.6`.
