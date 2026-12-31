namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using PgpSignatureSubpacketGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureSubpacketGenerator;
using PgpSignatureSubpacketVector = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureSubpacketVector;

/// <summary>
/// Callback to modify the contents of a <see cref="PgpSignatureSubpacketGenerator"/>.
/// The <see cref="OpenPgpKeyGenerator"/> already prepopulates the hashed subpacket areas of signatures during
/// key generation. This callback is useful to apply custom changes to the hashed subpacket area during the
/// generation process.
/// </summary>
public partial interface ISignatureSubpacketsFunction {
	/// <summary>
	/// Apply some changes to the given <see cref="PgpSignatureSubpacketGenerator"/> and return the result.
	/// It is also possible to replace the whole <see cref="PgpSignatureSubpacketGenerator"/> by returning another instance.
	/// Tipp: In order to replace a subpacket, make sure to prevent duplicates by first removing subpackets
	/// of the same type using <see cref="PgpSignatureSubpacketGenerator.RemovePacketsOfType"/>.
	/// To inspect the current contents of the generator, it is best to call
	/// <see cref="PgpSignatureSubpacketGenerator.Generate"/> and in turn inspect its contents using
	/// <see cref="PgpSignatureSubpacketVector.ToArray"/>.
	/// </summary>
	/// <param name="subpackets">original subpackets</param>
	/// <returns>non-null modified subpackets</returns>
	PgpSignatureSubpacketGenerator Apply(PgpSignatureSubpacketGenerator subpackets);
}

public sealed class ISignatureSubpacketsFunctionLambda(System.Func<PgpSignatureSubpacketGenerator, PgpSignatureSubpacketGenerator> body) : ISignatureSubpacketsFunction {
	public PgpSignatureSubpacketGenerator Apply(PgpSignatureSubpacketGenerator a0) {
		return body(a0);
	}
}
