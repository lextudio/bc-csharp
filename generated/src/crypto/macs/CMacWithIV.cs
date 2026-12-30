namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/*
 * A non-NIST variant which allows passing of an IV to the underlying CBC cipher.
 * <p>Note: there isn't really a good reason to use an IV here, use the regular CMac where possible.</p>
 */
public partial class CMacWithIV : CMac {
	public CMacWithIV(IBlockCipher cipher) : base(cipher) {
	}

	public CMacWithIV(IBlockCipher cipher, int macSizeInBits) : base(cipher, macSizeInBits) {
	}

	internal override void Validate(ICipherParameters @params) {
		// accept all
	}
}
