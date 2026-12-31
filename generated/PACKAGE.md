# LeXtudio.BouncyCastle.Cryptography

An unofficial build of [Bouncy Castle for .NET](https://github.com/bcgit/bc-csharp) for .NET 11. A program converts most of its code from
[bc-java](https://github.com/bcgit/bc-java); the types are those of `BouncyCastle.Cryptography`, with the ways of C#: `publicKey.Algorithm` instead of
`publicKey.GetAlgorithm()`, `SignatureScheme.RsaPkcs1Sha256`, and interfaces that begin with `I`. LeXtudio makes it for
[NGit](https://github.com/lextudio/ngit). The Legion of the Bouncy Castle neither makes nor supports it: for anything else take their package,
and report problems with this one at <https://github.com/lextudio/bc-csharp>.

This is a preview, and nobody has audited it.

## Use it

```xml
<PackageReference Include="LeXtudio.BouncyCastle.Cryptography" Version="2.8.0-preview.3" />
```

It does not stand in for `BouncyCastle.Cryptography`. A library compiled against that one, SSH.NET among others, does not run with this one, although
the assembly has the same name: do not use both in one program.

[The README of the generator](https://github.com/lextudio/bc-csharp/blob/generated/generated/README.md) says what differs, which tests pass, and which algorithms are slower.

## Licence

MIT, as Bouncy Castle: `LICENSE.md`. The support library in `generated/sharpen` is under the Eclipse Distribution License 1.0 (BSD-3-Clause): `sharpen/LICENSE.txt`.
