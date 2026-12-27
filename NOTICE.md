# Notices

This is a derived work (a translation to Rust) of

* **EdiabasLib**, https://github.com/uholeschak/ediabaslib, Copyright (c) Ulrich Holeschak,
  GNU General Public License version 3 (see `LICENSE.md`).
  Ported from commit `875a7b89eff4b6d3eef2e3259e268728cbfc3458`.

The serial port library `serialport` (https://github.com/serialport/serialport-rs) is used as an unmodified dependency
under the Mozilla Public License 2.0. All other dependencies have permissive licenses (MIT, Apache 2.0, BSD, ISC, Unicode).

The Base 32 code in `crates/ediabas/src/names.rs` follows `EdBase32.cs`, which has its own license:

> Copyright (c) 2019 Atif Aziz. All rights reserved.
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
> documentation files (the "Software"), to deal in the Software without restriction, including without limitation
> the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and
> to permit persons to whom the Software is furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all copies or substantial portions of
> the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO
> THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
> AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF
> CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
> IN THE SOFTWARE.
