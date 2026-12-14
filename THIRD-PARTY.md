# Third-party components of the Windows agent

SMP's own licence is the GNU AGPL v3 with the additional terms in [NOTICE](NOTICE). The
libraries SMP uses in general (Python packages, npm packages, Rust crates, Go modules)
keep their own licences and are listed in `NOTICE`. This file adds what the **device
tunnel** of the Windows agent (`agent/smp-agent/src/capabilities/tunnel/`) brings in:
one library compiled into `smp-agent.exe`, and one prebuilt binary that the exe carries
and loads at run time; and the list of trusted root certificates compiled into the
agent (webpki-roots, under a data licence). Not legal advice; the maintainer may still have the Wintun
point read by a lawyer (roadmap, section 6).

## boringtun (compiled into smp-agent.exe)

- What: a userspace implementation of the WireGuard protocol
  (<https://github.com/cloudflare/boringtun>, crate `boringtun` on crates.io), used through
  its library API `noise::Tunn` only. Pinned to exactly version 0.7.1 in
  `agent/smp-agent/Cargo.toml`.
- Licence: BSD-3-Clause, Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
- Its dependencies that are BSD-licensed too: `x25519-dalek` and `curve25519-dalek`
  (BSD-3-Clause, Copyright (c) isis agora lovecruft, Henry de Valence and others),
  `ip_network`, `ip_network_table` and `ip_network_table-deps-treebitmap`
  (BSD-2-Clause, Copyright (c) 2017 Jakub Onderka). The remaining new crates
  (`chacha20poly1305`, `blake2`, `parking_lot`, `tracing`, ...) are MIT and/or Apache-2.0;
  `agent/Cargo.lock` lists them all, and each crate's licence file is in its package.
- WireGuard is a registered trademark of Jason A. Donenfeld. BoringTun is not sponsored
  or endorsed by him, and neither is SMP.

The BSD-3-Clause conditions (condition 2 asks for this text in the documentation that
accompanies binary copies, which is why it is here and in `NOTICE`'s reference to this file):

```
Redistribution and use in source and binary forms, with or without modification, are
permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of
   conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of
   conditions and the following disclaimer in the documentation and/or other materials
   provided with the distribution.

3. Neither the name of the copyright holder nor the names of its contributors may be used
   to endorse or promote products derived from this software without specific prior
   written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

The BSD-2-Clause crates carry the same conditions without condition 3.

## Wintun: wintun.dll (carried by smp-agent.exe, loaded at run time)

- What: the virtual network adapter driver package of the WireGuard project
  (<https://www.wintun.net/>, Copyright (C) 2018-2021 WireGuard LLC). The agent uses
  the **prebuilt `wintun.dll`** from the official release zip, version **0.14.1**
  (`https://www.wintun.net/builds/wintun-0.14.1.zip`, SHA-256 of the zip
  `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`; SHA-256 of
  `wintun/bin/amd64/wintun.dll` inside it
  `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`).
- Licence: the "Prebuilt Binaries License" in that zip's `wintun/LICENSE.txt` (not the
  GPLv2 of Wintun's source code, which SMP neither builds nor includes). `tools/fetch-wintun.sh`
  keeps a copy of it next to the DLL (`agent/smp-agent/vendor/wintun/LICENSE.txt`) whenever it
  fetches the DLL.
- It is **not** open source and **not part of SMP's source**: the DLL is not in this
  repository (it is git-ignored). The build downloads it (`tools/fetch-wintun.sh`, run by
  `server/Dockerfile`'s agent stage), checks both SHA-256 values above, and embeds it in
  the exe; without it the agent still builds, and its tunnel reports "wintun not available".

What the licence asks, and how SMP meets it:

| Condition of the Prebuilt Binaries License | How SMP complies |
|---|---|
| 3a: don't reverse engineer, decompile, disassemble, extract from, or modify the Software | The DLL is embedded, written to disk and loaded byte for byte (`capabilities/tunnel/wintun_file.rs`; the SHA-256 of the copy on disk is compared with the embedded one at every start, and a different file is replaced by the unmodified one). Nothing is extracted from it or patched. |
| 3b: no derivative work, "except insofar as only the API interfaces of the `wintun.h` file ... (the Permitted API) are used" | The agent calls only functions declared in `wintun.h`: `WintunCreateAdapter`, `WintunCloseAdapter`, `WintunGetAdapterLUID`, `WintunStartSession`, `WintunEndSession`, `WintunGetReadWaitEvent`, `WintunReceivePacket`, `WintunReleaseReceivePacket`, `WintunAllocateSendPacket`, `WintunSendPacket` and `WintunSetLogger`, found with `GetProcAddress` after `LoadLibraryEx` (`platform/win/tunnel.rs`). The DLL is never linked into the exe. The header itself (`GPL-2.0 OR MIT`) is not copied: the signatures are declared in our own code. |
| 3c: don't remove any proprietary notices, labels or copyrights | Nothing is removed or changed: the DLL is unmodified, and its licence text is kept with it (above) and reproduced here by reference. |
| 3d: no redistribution, "except insofar as the Software is distributed alongside other software that uses the Software only via the Permitted API" | It is distributed together with `smp-agent.exe`, which uses it only as in 3b. It is not offered, sold or distributed on its own or under another name. |
| 3e: don't use the names of WireGuard LLC, the WireGuard project, the Wintun project or its contributors to endorse or promote products derived from the Software | SMP names Wintun only to say what it uses, as here, and does not claim that WireGuard LLC or the Wintun project endorses SMP. |
| Wintun's README: don't distribute files or drivers *named* "Wintun" other than the downloaded DLL | The adapter SMP creates is named "SMP" (tunnel type "SMP"); the only file named after Wintun is the unmodified `wintun.dll`. |
| 6: the licence ends if its terms are not followed; delete the Software and stop distributing it | If SMP stops complying, remove `tools/fetch-wintun.sh` from the build (or its call in `server/Dockerfile`): the agent builds and works without the DLL. |

To move to a newer Wintun, read its new `LICENSE.txt` first, then change the version and
both SHA-256 values in `tools/fetch-wintun.sh` (and above).

## webpki-roots: Mozilla's root certificates (compiled into smp-agent.exe)

- What: the list of root certificate authorities Mozilla trusts for websites, as the crate
  `webpki-roots` (<https://github.com/rustls/webpki-roots>, version 1 in
  `agent/smp-agent/Cargo.toml`), generated from the Common CA Database (CCADB). The agent
  trusts these next to the ones in Windows' certificate store when it checks the SMP
  server's certificate (`agent/smp-agent/src/core/tls.rs`): Windows ships only part of its
  roots in the store and fetches the rest only when a browser asks.
- Licence: the data is used under the CCADB Data Usage Terms; the crate's data is a derived
  work of it and is licensed under the **Community Data License Agreement - Permissive -
  Version 2.0** (`CDLA-Permissive-2.0`). Its condition 2.1 asks that the text of the
  agreement is made available with the shared data, which is why it is here and in
  `NOTICE`'s reference to this file. The crate's code that wraps the list is under the
  same licence; it is a dependency of `ureq` as well.

```
# Community Data License Agreement - Permissive - Version 2.0

This is the Community Data License Agreement - Permissive, Version
2.0 (the "agreement"). Data Provider(s) and Data Recipient(s) agree
as follows:

## 1. Provision of the Data

1.1. A Data Recipient may use, modify, and share the Data made
available by Data Provider(s) under this agreement if that Data
Recipient follows the terms of this agreement.

1.2. This agreement does not impose any restriction on a Data
Recipient's use, modification, or sharing of any portions of the
Data that are in the public domain or that may be used, modified,
or shared under any other legal exception or limitation.

## 2. Conditions for Sharing Data

2.1. A Data Recipient may share Data, with or without modifications, so
long as the Data Recipient makes available the text of this agreement
with the shared Data.

## 3. No Restrictions on Results

3.1. This agreement does not impose any restriction or obligations
with respect to the use, modification, or sharing of Results.

## 4. No Warranty; Limitation of Liability

4.1. All Data Recipients receive the Data subject to the following
terms:

THE DATA IS PROVIDED ON AN "AS IS" BASIS, WITHOUT REPRESENTATIONS,
WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED
INCLUDING, WITHOUT LIMITATION, ANY WARRANTIES OR CONDITIONS OF TITLE,
NON-INFRINGEMENT, MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.

NO DATA PROVIDER SHALL HAVE ANY LIABILITY FOR ANY DIRECT, INDIRECT,
INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING
WITHOUT LIMITATION LOST PROFITS), HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE DATA OR RESULTS,
EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGES.

## 5. Definitions

5.1. "Data" means the material received by a Data Recipient under
this agreement.

5.2. "Data Provider" means any person who is the source of Data
provided under this agreement and in reliance on a Data Recipient's
agreement to its terms.

5.3. "Data Recipient" means any person who receives Data directly
or indirectly from a Data Provider and agrees to the terms of this
agreement.

5.4. "Results" means any outcome obtained by computational analysis
of Data, including for example machine learning models and models'
insights.
```
