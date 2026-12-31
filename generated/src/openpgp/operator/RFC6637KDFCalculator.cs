namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;

/// <summary>Calculator for the EC based KDF algorithm described in RFC 6637</summary>
/// <remarks>Deprecated. this class is no longer required and will be removed.</remarks>
public partial class Rfc6637kdfCalculator {
	// "Anonymous Sender    ", which is the octet sequence
	private static readonly byte[] ANONYMOUS_SENDER = Hex.Decode("416E6F6E796D6F75732053656E64657220202020");

	private readonly IPgpDigestCalculator digCalc;

	private readonly int keyAlgorithm;

	public Rfc6637kdfCalculator(IPgpDigestCalculator digCalc, int keyAlgorithm) {
		this.digCalc = digCalc;
		this.keyAlgorithm = keyAlgorithm;
	}

	public virtual byte[] CreateKey(DerObjectIdentifier curveOID, ECPoint s, byte[] recipientFingerPrint) {
		try {
			// RFC 6637 - Section 8
			// curve_OID_len = (byte)len(curve_OID);
			// Param = curve_OID_len || curve_OID || public_key_alg_ID || 03
			// || 01 || KDF_hash_ID || KEK_alg_ID for AESKeyWrap || "Anonymous
			// Sender    " || recipient_fingerprint;
			// Z_len = the key size for the KEK_alg_ID used with AESKeyWrap
			// Compute Z = KDF( S, Z_len, Param );
			ByteArrayOutputStream pOut = new ByteArrayOutputStream();
			byte[] encOid = curveOID.GetEncoded();
			pOut.Write(encOid, 1, encOid.Length - 1);
			pOut.Write(IPublicKeyAlgorithmTags.Ecdh);
			pOut.Write(0x03);
			pOut.Write(0x01);
			pOut.Write(digCalc.Algorithm);
			pOut.Write(keyAlgorithm);
			pOut.Write(ANONYMOUS_SENDER);
			pOut.Write(recipientFingerPrint);
			return KDF(digCalc, s, GetKeyLen(keyAlgorithm), pOut.ToByteArray());
		}
		catch (System.IO.IOException e) {
			throw new PgpException("Exception performing KDF: " + e.Message, e);
		}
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
	private static byte[] KDF(IPgpDigestCalculator digCalc, ECPoint s, int keyLen, byte[] param) {
		byte[] ZB = s.AffineXCoord.Encoded;
		OutputStream dOut = digCalc.OutputStream;
		dOut.Write(0x00);
		dOut.Write(0x00);
		dOut.Write(0x00);
		dOut.Write(0x01);
		dOut.Write(ZB);
		dOut.Write(param);
		byte[] digest = digCalc.Digest;
		byte[] key = new byte[keyLen];
		JavaSystem.Arraycopy(digest, 0, key, 0, key.Length);
		return key;
	}

	private static int GetKeyLen(int algID) {
		switch (algID) {
		case ISymmetricKeyAlgorithmTags.Aes128:
			return 16;
		case ISymmetricKeyAlgorithmTags.Aes192:
			return 24;
		case ISymmetricKeyAlgorithmTags.Aes256:
			return 32;
		default:
			throw new PgpException("unknown symmetric algorithm ID: " + algID);
		}
	}
}
