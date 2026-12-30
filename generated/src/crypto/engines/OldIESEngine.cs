namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using BufferedBlockCipher = Org.BouncyCastle.Crypto.BufferedBlockCipher;
using IBasicAgreement = Org.BouncyCastle.Crypto.IBasicAgreement;
using IDerivationFunction = Org.BouncyCastle.Crypto.IDerivationFunction;
using IMac = Org.BouncyCastle.Crypto.IMac;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/*
 * Support class for constructing integrated encryption ciphers
 * for doing basic message exchanges on top of key agreement ciphers.
 * Follows the description given in IEEE Std 1363a.
 */
public partial class OldIesEngine : IesEngine {
	/*
	 * set up for use with stream mode, where the key derivation function
	 * is used to provide a stream of bytes to xor with the message.
	 *
	 * @param agree the key agreement used as the basis for the encryption
	 * @param kdf   the key derivation function used for byte generation
	 * @param mac   the message authentication code generator for the message
	 */
	public OldIesEngine(IBasicAgreement agree, IDerivationFunction kdf, IMac mac) : base(agree, kdf, mac) {
	}

	/*
	 * set up for use in conjunction with a block cipher to handle the
	 * message.
	 *
	 * @param agree  the key agreement used as the basis for the encryption
	 * @param kdf    the key derivation function used for byte generation
	 * @param mac    the message authentication code generator for the message
	 * @param cipher the cipher to used for encrypting the message
	 */
	public OldIesEngine(IBasicAgreement agree, IDerivationFunction kdf, IMac mac, BufferedBlockCipher cipher) : base(agree, kdf, mac, cipher) {
	}

	protected override byte[] GetLengthTag(byte[] p2) {
		byte[] L2 = new byte[4];
		if (p2 != null) {
			Pack.IntToBigEndian(p2.Length * 8, L2, 0);
		}
		return L2;
	}
}
