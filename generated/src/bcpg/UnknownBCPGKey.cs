namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/*
 * Key class for unknown/unsupported OpenPGP key types.
 */
public partial class UnknownBcpgKey : OctetArrayBcpgKey {
	public UnknownBcpgKey(int length, BcpgInputStream @in) : base(length, @in) {
	}

	public UnknownBcpgKey(int length, byte[] key) : base(length, key) {
	}
}
