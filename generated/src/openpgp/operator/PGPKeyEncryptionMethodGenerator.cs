namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using ContainedPacket = Org.BouncyCastle.Bcpg.ContainedPacket;

/// <summary>
/// An encryption method that can be applied to encrypt data in a <see cref="PgpEncryptedDataGenerator"/>.
/// </summary>
public partial interface IPgpKeyEncryptionMethodGenerator {
	ContainedPacket Generate(IPgpDataEncryptorBuilder dataEncryptorBuilder, byte[] sessionKey);
}

public sealed class IPgpKeyEncryptionMethodGeneratorLambda(System.Func<IPgpDataEncryptorBuilder, byte[], ContainedPacket> body) : IPgpKeyEncryptionMethodGenerator {
	public ContainedPacket Generate(IPgpDataEncryptorBuilder a0, byte[] a1) {
		return body(a0, a1);
	}
}
