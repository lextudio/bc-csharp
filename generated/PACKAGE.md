# LeXtudio.BouncyCastle.Cryptography

An unofficial build of [Bouncy Castle for .NET](https://github.com/bcgit/bc-csharp) for .NET 11. A program converts most of its code from
[bc-java](https://github.com/bcgit/bc-java); the names and types are those of `BouncyCastle.Cryptography`. LeXtudio makes it for
[NGit](https://github.com/lextudio/ngit). The Legion of the Bouncy Castle neither makes nor supports it: for anything else take their package,
and report problems with this one at <https://github.com/lextudio/bc-csharp>.

This is a preview, and nobody has audited it.

## Use it

The assembly has the name, the version and the key of `BouncyCastle.Cryptography`, so libraries compiled against that one, SSH.NET among others,
run with this one. When such a library brings the original package along, the build takes the file with the higher version, which is this one up to
version 2.8.0 of the original. To be sure, leave the files of the original out:

```xml
<PackageReference Include="LeXtudio.BouncyCastle.Cryptography" Version="2.8.0-preview.1" />
<PackageReference Include="BouncyCastle.Cryptography" Version="2.7.0" ExcludeAssets="all" />
```

Not all of the interface is the same.
[The README of the generator](https://github.com/lextudio/bc-csharp/blob/generated/generated/README.md) says what differs, which tests pass, and which algorithms are slower.

## Licence

MIT, as Bouncy Castle: `LICENSE.md`. The support library in `generated/sharpen` is under the Eclipse Distribution License 1.0 (BSD-3-Clause): `sharpen/LICENSE.txt`.
