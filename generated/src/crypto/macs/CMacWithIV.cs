namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/// <summary>A non-NIST variant which allows passing of an IV to the underlying CBC cipher.</summary>
/// <remarks>
/// Note: there isn't really a good reason to use an IV here, use the regular CMac where possible.
/// </remarks>
public partial class CMacWithIV : CMac {
	public CMacWithIV(IBlockCipher cipher) : base(cipher) {
	}

	public CMacWithIV(IBlockCipher cipher, int macSizeInBits) : base(cipher, macSizeInBits) {
	}

	internal override void Validate(ICipherParameters @params) {
		// accept all
	}
}
