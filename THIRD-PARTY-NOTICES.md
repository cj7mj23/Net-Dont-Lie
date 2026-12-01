# Avisos de terceros

Net Don't Lie se distribuye bajo licencia MIT (ver `LICENSE`). El ejecutable incluye, sin modificar,
los siguientes componentes de terceros como recursos incrustados:

| Componente | Uso en NDL | Licencia | Proyecto |
|---|---|---|---|
| SSH.NET 2026.0.0 (`Renci.SshNet`) | Cliente SSH de la pestaña Terminal | MIT | https://github.com/sshnet/SSH.NET |
| BouncyCastle.Cryptography | Criptografía usada por SSH.NET | MIT | https://github.com/bcgit/bc-csharp |
| Microsoft.Bcl.AsyncInterfaces, Microsoft.Bcl.Cryptography, Microsoft.Extensions.DependencyInjection.Abstractions, Microsoft.Extensions.Logging.Abstractions, System.Buffers, System.Formats.Asn1, System.Memory, System.Numerics.Vectors, System.Runtime.CompilerServices.Unsafe, System.Threading.Tasks.Extensions | Dependencias de SSH.NET en .NET Framework | MIT | https://github.com/dotnet/runtime |

## Base de fabricantes (OUI)

`src/NetDontLie/oui.txt.gz` contiene la lista de prefijos MAC y fabricantes del registro público de la
**IEEE Registration Authority** (MA-L, MA-M y MA-S). Se puede regenerar desde los CSV oficiales del IEEE con
`tools/update_oui.py` (instrucciones en el propio script).

## Opcional, no incluido

- **Npcap** (https://npcap.com): si está instalado, la pestaña Captura lo usa para la captura completa.
  NDL no lo incluye ni lo redistribuye; cada usuario lo instala por su cuenta con su propia licencia.

---

Las licencias MIT de los componentes anteriores exigen conservar su aviso de copyright, que se reproduce aquí:

> **SSH.NET** — Copyright (c) Renci, Oleg Kapeljushnik, Gert Driesen, Rob Hague and contributors.
> **Bouncy Castle** — Copyright (c) 2000-2024 The Legion of the Bouncy Castle Inc. (https://www.bouncycastle.org).
> **.NET** — Copyright (c) .NET Foundation and Contributors.
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
> documentation files (the "Software"), to deal in the Software without restriction, including without limitation
> the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to
> permit persons to whom the Software is furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all copies or substantial portions of
> the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
> WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
> COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
> OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
