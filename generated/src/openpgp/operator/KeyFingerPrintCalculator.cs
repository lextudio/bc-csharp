namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;

public partial interface IKeyFingerPrintCalculator {
	byte[] CalculateFingerprint(PublicKeyPacket publicPk);
}

public sealed class IKeyFingerPrintCalculatorLambda(System.Func<PublicKeyPacket, byte[]> body) : IKeyFingerPrintCalculator {
	public byte[] CalculateFingerprint(PublicKeyPacket a0) {
		return body(a0);
	}
}
