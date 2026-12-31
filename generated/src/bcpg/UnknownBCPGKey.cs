namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>Key class for unknown/unsupported OpenPGP key types.</summary>
public partial class UnknownBcpgKey : OctetArrayBcpgKey {
	public UnknownBcpgKey(int length, BcpgInputStream @in) : base(length, @in) {
	}

	public UnknownBcpgKey(int length, byte[] key) : base(length, key) {
	}
}
