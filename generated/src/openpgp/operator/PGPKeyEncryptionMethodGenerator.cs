namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Sharpen;
using ContainedPacket = Org.BouncyCastle.Bcpg.ContainedPacket;

/*
 * An encryption method that can be applied to encrypt data in a {@link PGPEncryptedDataGenerator}.
 */
public partial interface IPgpKeyEncryptionMethodGenerator {
	ContainedPacket Generate(IPgpDataEncryptorBuilder dataEncryptorBuilder, byte[] sessionKey);
}

public sealed class IPgpKeyEncryptionMethodGeneratorLambda(System.Func<IPgpDataEncryptorBuilder, byte[], ContainedPacket> body) : IPgpKeyEncryptionMethodGenerator {
	public ContainedPacket Generate(IPgpDataEncryptorBuilder a0, byte[] a1) {
		return body(a0, a1);
	}
}
