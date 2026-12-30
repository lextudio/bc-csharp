namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/*
 * Add a constructor fort GNU-extended S2K
 * <p>
 * This extension is documented on GnuPG documentation DETAILS file,
 * section "GNU extensions to the S2K algorithm". Its support is
 * already present in S2K class but lack for a constructor.
 */
public partial class GnuExtendedS2k : S2k {
	public GnuExtendedS2k(int mode) : base((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(0x0)) {
		this.type = S2k.GNU_DUMMY_S2K;
		this.protectionMode = mode;
	}
}
