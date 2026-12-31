# Bouncy Castle for .NET, generated from the Java library

This folder holds a version of `BouncyCastle.Cryptography` whose code is converted from
[bc-java](https://github.com/bcgit/bc-java) by a program. It first has the names and types of the C# library in `crypto/src`, and is then given the
[ways of C#](#the-ways-of-c): properties, `Sha256`-style constants and `I` before interfaces.
It is an experiment. `crypto/src` stays as it is: the generator reads it.

| Folder | What it is |
|---|---|
| `src` | Converted from Java. Never edited by hand. |
| `kept` | What only the C# library has, taken from `crypto/src`: whole types, and members of converted types. Never edited by hand. |
| `own` | Written by hand: the parts of the C# interface that neither of the two gives. It has the names of the C# library; what is compiled is in `styled`. |
| `styled` | `own` and the tests with the names that `src` and `kept` have. Never edited by hand. |
| `sharpen` | The part of the Java class library that the converted code uses, in C#, as `Org.BouncyCastle.Sharpen`. |
| `gen` | The generator: the converter in Java, three tools in C#, and the lists of names and corrections. |
| `test` | Runs the tests in `crypto/test` on the generated library. |

## Generate it

    pwsh generated/convert.ps1

needs git, a JDK 25 and the .NET SDK 11, and takes about ten minutes. `-Test` also runs the converted tests of the Java library.
`gen/sources.json` names the commit of bc-java, and a release for three packages that the Java library has given up or changed since. To follow a newer one, change the commit, bring `gen/bc-java.patch` up to date and run it.
To follow a newer C# library, merge it and run it.

The steps:

1. The C# library is compiled, and its interface listed.
2. The Java sources are checked out, the older packages from their release, and patched. The converter lists their types and members, and a tool finds the partner of each in the C#
   library: its name, whether it is a property, and which types it takes and returns. `gen/rules.txt` has what cannot be found out.
3. The converter writes C#. A tool writes the tables of Picnic, which the Java library reads from files. `gen/edits-java.txt` corrects what it cannot do. In this state the converted Java tests run.
4. `gen/edits-net.txt` makes the exceptions and checks those of the C# library, and a tool turns constants into fields where that one has fields.
5. Another tool takes from `crypto/src` what the converted code lacks, compiles both together, and takes out again what does not compile
   and what nobody uses.
   `gen/edits-kept.txt` corrects it. Then the interface is compared with that of the C# library; `gen/work/differences.txt` lists what differs.
6. A last tool gives the library and its tests the ways of C#.

## The ways of C#

Each is on by default; `convert.ps1 -NoStyle Properties,Constants` leaves some out.

| Style | What it does |
|---|---|
| `XmlDocs` | Javadoc becomes the XML documentation that editors show (step 3). |
| `Properties` | `GetX()`, `IsX()` and `SetX(v)` become the property `X`, unless a call moves something on or the name is taken. |
| `Constants` | `MAX_VALUE` becomes `MaxValue`. |
| `Interfaces` | The names of interfaces begin with `I`. |

The last three are one tool, `gen/style`, which renames what others see in the compiled code of the library, the tests and the code written by hand
together. A name that does not compile keeps the old one, and a name that stands alone must mean what it meant before. The support library in `sharpen`
keeps its names. Text in comments keeps the old names too, except for what documentation refers to.

## What is converted

79 % of the lines of code come from the Java library, 19 % from the C# library, and 2 % are written by hand (`own` and `sharpen`).

Converted are ASN.1, the ciphers, digests and signatures, the elliptic curves, OpenPGP and TLS, and the post-quantum algorithms. Classic McEliece, FrodoKEM and
Picnic come from release 1.85 of the Java library: the C# library has these versions, while the Java library went on to the ISO versions of the first two and
removed the third.

These come from the C# library:

- CMS, X.509 and PKIX above the ASN.1 level, `Org.BouncyCastle.Security`, OpenSSL, TSP, OCSP, CMP, CRMF and PKCS #12. The Java library builds them on
  certificate holders and on operators that are handed in, or on `java.security`, so its classes have another interface. To convert them would need a layer
  between the two that is longer than what it replaces. The few classes that do not depend on it, mostly exceptions, would lose more of the interface than they gain.
- What the Java library does not have: zlib, streams of .NET, methods with spans, the use of processor instructions, the composite signatures.
- Classes that the C# library protects better, among them RSA, Diffie-Hellman, ElGamal and Naccache-Stern: it hides the secret from who measures the time, and
  refuses more keys. These and others whose interface would change have a rule `H` in `gen/rules.txt`.

## Tests

    dotnet test generated/test                          # the generated library
    dotnet test generated/test -p:Library=published     # the C# library itself, to compare; delete generated/test/obj in between

Many tests need the files of <https://github.com/bcgit/bc-test-data> (8 GB) in a folder next to this repository, and fail without them with both libraries.
With them, 3196 of 3226 pass and 25 are skipped. Two fail with the C# library as well (`Asn1TimeFormatTest`: .NET 11 takes the hour 24 as midnight), the other three are below.

Two tests are only here: `SpanOverloadsTest` compares the methods with spans to those with arrays, because the first often come from the C# library and the
second from the Java library, and `HashSlhDsaDigestTest` covers a change of the Java sources. Where a class of the Java library does more than that of the C#
library, a rule `A` in `gen/rules.txt` makes the methods with spans call those with arrays.

Five files of tests look into classes that are other ones here, and are left out; one of them, `BinPolyTest`, has 541 tests of a class that the C# library uses
in its own BIKE and HQC, while the converted ones calculate for themselves. Four have small changes:

- `BcTlsCryptoTest`, `AbstractTlsServerResetTest`: fields have a Java collection as their type.
- `ReaderTest`: lengths may have up to 63 bits, not 31, so the text of two errors is another one.
- `PGPSignatureTest`: a signature must have the type of a certification to be verified as one. The Java library checks that.

Three tests fail for a reason of this kind:

- `BytesBooleansTest` (2): a packet with a wrong length is refused when it is read, not when its value is asked for.
- `OpenSshKeyParsingTest.TestFailures`: encrypted keys are supported, so the text of the error is another one.

`convert.ps1 -Test` runs 256 tests of the Java library that came through the converter, before the corrections for .NET. 17 of them fail, because
they ask for something that only Java has, while the tests of the C# library for the same classes pass:

- the class or the text of a Java exception: `BitStringTest`, `GiftCofbTest`, `Grain128AeadTest`, `InputStreamTest`, `ParallelHashTest`,
  `PgpPaddingTest`, `PGPv6SignatureTest`, `RomulusTest`, `RsaBlindSignatureTest`, `SM2SignerTest`, `SP80038GTest`, `StreamLimitTest`, `XofUtilsTest`
- dates written by `SimpleDateFormat`: `GeneralizedTimeTest`, `UtcTimeTest`
- the Turkish locale, and class files: `X500NameTest`, `ConstantTimeUsageTest`

## Package

    pwsh generated/pack.ps1

makes `LeXtudio.BouncyCastle.Cryptography`. Its assembly has the name, the version and the key of the C# library, but with the ways of C# the names of
many members are others, so that what was compiled against that one does **not** run with it. `PACKAGE.md` is its description. The workflow `generated.yml` tests this branch on Linux, and publishes the package to GitHub Packages when a tag
`v<version>` is pushed.

## Limits

- Before the ways of C#, 93 % of the constructors, 95 % of the methods, 98 % of the properties and 96 % of the fields are the same as in the C# library.
- .NET 11 only. The converted interfaces have methods with a body, so .NET Framework and .NET Standard 2.0 are not possible.
- `Org.BouncyCastle.Sharpen.InputStream` and `Org.BouncyCastle.Sharpen.OutputStream` are base classes of public streams. They are streams of .NET as well.
- A program or library compiled against the C# library, SSH.NET among them, needs that library.
- The support library looks into types at run time, so the package does not say that it can be trimmed, as the C# library does.
- `own/Interfaces.cs` connects methods that only one of the libraries has in an interface. A class of your own has to implement one of each pair, such as
  `Stream` or `GetOutputStream()` of `TlsStreamVerifier`; the compiler does not ask for it, and with neither the call never ends. `BcChaCha20Poly1305` (internal)
  takes additional data only in `DoFinal`, not in `Init`. 14 signers that only the Java library has as an `ISigner`, HSS and
  LMS among them, have no `AlgorithmName` and `GetMaxSignatureSize` and throw a `NotSupportedException`.
- Overloads with spans that the Java library does not have often copy to an array first.
- The fast paths of the C# library for instructions of the processor are not all used. Measured on an Apple silicon Mac against `crypto/src`:
  SHA-256 is faster (0.7 times the time), AES-GCM about the same (1.1), RSA signatures take 1.6 times and ECDSA P-256 signatures 4 times as long.
  BIKE and HQC do not use them either; how much slower they are was not measured.

## Licence

As the rest of this repository. `sharpen` and the converter come from [lextudio/ngit](https://github.com/lextudio/ngit), under the Eclipse Distribution License 1.0.
