namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using HkdfBytesGenerator = Org.BouncyCastle.Crypto.Generators.HkdfBytesGenerator;
using HkdfParameters = Org.BouncyCastle.Crypto.Parameters.HkdfParameters;
using IPgpDigestCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculator;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;

/*
 * Calculator for the EC based KDF algorithm described in RFC 6637
 */
internal partial class Rfc6637kdfCalculator {
	// "Anonymous Sender    ", which is the octet sequence
	private static readonly byte[] ANONYMOUS_SENDER = Hex.Decode("416E6F6E796D6F75732053656E64657220202020");

	private readonly IPgpDigestCalculator digCalc;

	private readonly int keyAlgorithm;

	public Rfc6637kdfCalculator(IPgpDigestCalculator digCalc, int keyAlgorithm) {
		this.digCalc = digCalc;
		this.keyAlgorithm = keyAlgorithm;
	}

	public virtual byte[] CreateKey(ECPoint s, byte[] userKeyingMaterial) {
		return CreateKey(s.AffineXCoord.GetEncoded(), userKeyingMaterial);
	}

	public virtual byte[] CreateKey(byte[] secret, byte[] userKeyingMaterial) {
		try {
			// RFC 6637 - Section 8
			return KDF(digCalc, secret, GetKeyLen(keyAlgorithm), userKeyingMaterial);
		}
		catch (System.IO.IOException e) {
			throw new PgpException("Exception performing KDF: " + e.Message, e);
		}
	}

	/*
	 * Creates a session key for X25519 or X448 encryption based on the provided algorithm and key algorithm.
	 * <p>
	 * The method follows the specifications outlined in the OpenPGP standards, specifically sections 5.1.6 and 5.1.7
	 * of rfc9580.
	 *
	 * @param algorithm    The algorithm to use for key derivation, such as SHA256 or SHA512.
	 * @param keyAlgorithm The key algorithm identifier, representing AES-128 or AES-256.
	 * @param prepend      The bytes to prepend before deriving the key, which should include:
	 *                     - 32/56 octets of the ephemeral X25519 or X448 public key
	 *                     - 32/56 octets of the recipient public key material
	 *                     - 32/56 octets of the shared secret
	 * @param info         The info parameter used in the HKDF function. For X25519, use "OpenPGP X25519".
	 *                     For X448, use "OpenPGP X448".
	 * @return The derived key for encryption.
	 * @throws PGPException If an error occurs during key derivation.
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html">rfc9580 - OpenPGP</a>
	 */
	public static byte[] CreateKey(int algorithm, int keyAlgorithm, byte[] prepend, string info) {
		HkdfBytesGenerator hkdf = new HkdfBytesGenerator(BcImplProvider.CreateDigest(algorithm));
		hkdf.Init(new HkdfParameters(prepend, null, global::Org.BouncyCastle.Utilities.Strings.ToByteArray(info)));
		byte[] key = new byte[GetKeyLen(keyAlgorithm)];
		hkdf.GenerateBytes(key, 0, key.Length);
		return key;
	}

	// RFC 6637 - Section 7
	//   Implements KDF( X, oBits, Param );
	//   Input: point X = (x,y)
	//   oBits - the desired size of output
	//   hBits - the size of output of hash function Hash
	//   Param - octets representing the parameters
	//   Assumes that oBits <= hBits
	//   Convert the point X to the octet string, see section 6:
	//   ZB' = 04 || x || y
	//   and extract the x portion from ZB'
	//         ZB = x;
	//         MB = Hash ( 00 || 00 || 00 || 01 || ZB || Param );
	//   return oBits leftmost bits of MB.
	private static byte[] KDF(IPgpDigestCalculator digCalc, byte[] ZB, int keyLen, byte[] param) {
		OutputStream dOut = digCalc.GetOutputStream();
		dOut.Write(0x00);
		dOut.Write(0x00);
		dOut.Write(0x00);
		dOut.Write(0x01);
		dOut.Write(ZB);
		dOut.Write(param);
		byte[] digest = digCalc.GetDigest();
		byte[] key = new byte[keyLen];
		JavaSystem.Arraycopy(digest, 0, key, 0, key.Length);
		return key;
	}

	private static int GetKeyLen(int algID) {
		switch (algID) {
		case ISymmetricKeyAlgorithmTags.AES_128:
		case ISymmetricKeyAlgorithmTags.CAMELLIA_128:
			return 16;
		case ISymmetricKeyAlgorithmTags.AES_192:
		case ISymmetricKeyAlgorithmTags.CAMELLIA_192:
			return 24;
		case ISymmetricKeyAlgorithmTags.AES_256:
		case ISymmetricKeyAlgorithmTags.CAMELLIA_256:
			return 32;
		default:
			throw new PgpException("unknown symmetric algorithm ID: " + algID);
		}
	}
}
