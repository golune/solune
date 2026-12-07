# Dependencies and references

The CLI builds with Zig 0.17.1 and its standard library and directly uses Linux system calls. It has no external runtime library or network-service dependency. The desktop uses Qt Widgets 6.12.1 and OpenSSL 4.1.0, linked through a C++20 adapter and the Zig engine. Build discovery uses pkg-config. Qt is available under LGPL/GPL and commercial licenses. OpenSSL 3 and later use Apache-2.0. Follow your distribution's license obligations if packaging these libraries.

The desktop uses optional installed programs for selected actions. Integration checks use KeePassXC CLI 2.8.0, GnuPG 2.4.9, OpenSSH 10.6p2, and Yubico Personalization 1.20.0's `ykchalresp`. The Yubico utility was checked without a connected device. These programs run independently and are installed separately. Python 3 runs CLI tests and benchmarks. The independent C test writer uses OpenSSL and the Threefish source copied to a scratch directory with a local build-time width change.

The bundled English passphrase list is EFF's long wordlist by Joseph Bonneau and the Electronic Frontier Foundation. Solune retains the 7,776 original words in order and removes the leading dice indices. The list is distributed under CC BY 4.0. [EFF long wordlist](https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt) · [EFF copyright policy](https://www.eff.org/copyright) · [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)

| Local reference | Revision | License considerations |
| --- | --- | --- |
| KeePassXC | `2bc4c186808a877226d3ec5bc1ed247d0dccc70e` | GPL-covered application and separately licensed components listed in the clone. Consult individual notices for any reuse. |
| threefishcipher | `7588fb781dd6ea867f24f31f0941d09fa10517d0` | The author dedicates the implementation to the public domain in its README. |
| PGPonyDesktop | `3df849bd3c98d9adc563f25a2d1c578b7a2939ab` | Apache-2.0 project with separate third-party notices. |

Reference checkouts are local research inputs. No reference UI assets, application code or third-party binaries are redistributed by the Solune runtime.

Regenerate the independent test envelope from the project root. The width change is confined to the scratch copy.

```sh
scratch=$(mktemp -d)
cp threefishcipher/tfenc.c threefishcipher/tfdef.h threefishcipher/tfcore.h "$scratch/"
sed -i 's/^#define TF_256BITS/#define TF_1024BITS/' "$scratch/tfdef.h"
cc -Wall -Wextra -I"$scratch" tests/envelope_reference.c "$scratch/tfenc.c" \
    $(pkg-config --cflags --libs libcrypto) -o "$scratch/reference"
"$scratch/reference" | xxd -p -c 32
"$scratch/reference" hardware | xxd -p -c 32
```
