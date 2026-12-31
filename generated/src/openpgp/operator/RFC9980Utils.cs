namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using MLKemCompositePublicBcpgKey = Org.BouncyCastle.Bcpg.MLKemCompositePublicBcpgKey;
using PublicKeyUtils = Org.BouncyCastle.Bcpg.PublicKeyUtils;
using Strings = Org.BouncyCastle.Utilities.Strings;
using SymmetricKeyUtilities = Org.BouncyCastle.Bcpg.SymmetricKeyUtilities;

/// <summary>
/// Byte-level building blocks of the ML-KEM + ECDH composite encryption schemes of RFC 9980 that are shared by
/// the lightweight (<c>.bc</c>) and JCA (<c>.jcajce</c>) operators: the key combiner of sec. 4.2.1
/// and the PKESK algorithm-specific field layout of sec. 4.3.1. The composite signature schemes need no such
/// helpers - their signatures are the plain concatenation of the two component signatures.
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-4"/>
public partial class Rfc9980Utils {
	/// <summary>
	/// The domain separation constant of the key combiner (RFC 9980 sec. 4.2.1): the UTF-8 encoding of
	/// "OpenPGPCompositeKDFv1".
	/// </summary>
	public static readonly byte[] DomSep = Strings.ToByteArray("OpenPGPCompositeKDFv1");

	/// <summary>
	/// The symmetric algorithm the composite schemes wrap the session key with (RFC 9980 sec. 4.2):
	/// AES-256 key wrap as per RFC 3394.
	/// </summary>
	public const int KeyWrapAlgorithm = ISymmetricKeyAlgorithmTags.Aes256;

	private Rfc9980Utils() {
	}

	/// <summary>Compute the key encryption key of the composite scheme (RFC 9980 sec. 4.2.1):</summary>
	/// <param name="sha3_256">a fresh digest calculator for <see cref="IHashAlgorithmTags.Sha3_256"/></param>
	/// <param name="mlkemKeyShare">the ML-KEM key share (shared secret key) as an octet string</param>
	/// <param name="ecdhKeyShare">the ECDH key share as an octet string</param>
	/// <param name="ecdhCipherText">the ECDH ciphertext (the ephemeral public key) as an octet string</param>
	/// <param name="ecdhPublicKey">the ECDH public key of the recipient as an octet string</param>
	/// <param name="algorithmId">the OpenPGP algorithm ID of the public key encryption algorithm</param>
	/// <returns>the 32 octet KEK</returns>
	/// <exception cref="PgpException">if the digest calculator is not SHA3-256 or the KEK cannot be computed</exception>
	/// <remarks>
	/// <code>
	/// KEK = SHA3-256(mlkemKeyShare || ecdhKeyShare || ecdhCipherText || ecdhPublicKey || algId || domSep || len(domSep))
	/// </code>
	/// </remarks>
	public static byte[] DeriveKEK(IPgpDigestCalculator sha3_256, byte[] mlkemKeyShare, byte[] ecdhKeyShare, byte[] ecdhCipherText, byte[] ecdhPublicKey, int algorithmId) {
		if (sha3_256.Algorithm != IHashAlgorithmTags.Sha3_256) {
			throw new PgpException("RFC 9980 key combiner requires SHA3-256, got hash algorithm " + sha3_256.Algorithm);
		}
		if (!PublicKeyUtils.IsMLKEMCompositeAlgorithm(algorithmId)) {
			throw new PgpException("not an ML-KEM composite algorithm: " + algorithmId);
		}
		try {
			OutputStream @out = sha3_256.OutputStream;
			@out.Write(mlkemKeyShare);
			@out.Write(ecdhKeyShare);
			@out.Write(ecdhCipherText);
			@out.Write(ecdhPublicKey);
			@out.Write(algorithmId);
			@out.Write(DomSep);
			@out.Write(DomSep.Length);
			@out.Close();
		}
		catch (System.IO.IOException e) {
			throw new PgpException("cannot compute RFC 9980 KEK: " + e.Message, e);
		}
		return sha3_256.Digest;
	}

	/// <summary>
	/// Return true if the symmetric algorithm may be named by a v3 PKESK packet of a composite scheme.
	/// RFC 9980 sec. 4.3.1 restricts it to AES-128, AES-192 and AES-256.
	/// </summary>
	/// <param name="symmetricKeyAlgorithm">symmetric key algorithm ID</param>
	/// <returns>true for the three AES key sizes</returns>
	public static bool IsAllowedV3PKESKSymmetricAlgorithm(int symmetricKeyAlgorithm) {
		return symmetricKeyAlgorithm == ISymmetricKeyAlgorithmTags.Aes128 || symmetricKeyAlgorithm == ISymmetricKeyAlgorithmTags.Aes192 || symmetricKeyAlgorithm == ISymmetricKeyAlgorithmTags.Aes256;
	}

	/// <summary>
	/// Check that a session key unwrapped from a v3 PKESK packet of a composite scheme is consistent with the
	/// symmetric algorithm octet the packet carries in the clear: the algorithm MUST be an AES variant and the
	/// key length MUST match it (RFC 9980 sec. 4.3.1).
	/// </summary>
	/// <param name="symmetricKeyAlgorithm">symmetric key algorithm ID from the PKESK packet</param>
	/// <param name="sessionKey">the unwrapped session key</param>
	/// <exception cref="PgpException">if the algorithm is not AES or the key length does not match it</exception>
	public static void CheckV3SessionKey(int symmetricKeyAlgorithm, byte[] sessionKey) {
		if (!IsAllowedV3PKESKSymmetricAlgorithm(symmetricKeyAlgorithm)) {
			throw new PgpException("v3 PKESK packet of an ML-KEM composite scheme MUST use AES-128, AES-192 or AES-256, got symmetric algorithm " + symmetricKeyAlgorithm);
		}
		if (sessionKey.Length != SymmetricKeyUtilities.GetKeyLengthInOctets((global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(symmetricKeyAlgorithm))) {
			throw new PgpException("unwrapped session key length (" + sessionKey.Length + ") does not match symmetric algorithm " + symmetricKeyAlgorithm);
		}
	}

	/// <summary>
	/// Parse the algorithm-specific field of a PKESK packet of a composite scheme (RFC 9980 sec. 4.3.1):
	/// </summary>
	/// <param name="enc">the PKESK's encrypted session key data</param>
	/// <param name="algorithmId">the public key algorithm ID of the packet, which fixes the two ciphertext lengths</param>
	/// <param name="containsSKAlg">whether the packet version carries the symmetric-key algorithm octet (v3)</param>
	/// <returns>
	/// a four-element array of the ECDH ciphertext, the ML-KEM ciphertext, the wrapped session key C,
	/// and the symmetric algorithm octet (a one-element array for a v3 packet, empty otherwise)
	/// </returns>
	/// <exception cref="PgpException">if the data is shorter than its declared lengths require</exception>
	/// <remarks>
	/// <code>
	/// ecdhCipherText || mlkemCipherText || len(C, symAlgId) (|| symAlgId) || C
	/// </code>
	/// where the one-octet symAlgId is present only in a v3 packet.
	/// </remarks>
	public static byte[][] ParseEncryptedSessionKey(byte[] enc, int algorithmId, bool containsSKAlg) {
		if (!PublicKeyUtils.IsMLKEMCompositeAlgorithm(algorithmId)) {
			throw new PgpException("not an ML-KEM composite algorithm: " + algorithmId);
		}
		int ecdhLen = MLKemCompositePublicBcpgKey.GetECDHPublicKeyLength(algorithmId);
		int mlkemLen = MLKemCompositePublicBcpgKey.GetMLKEMCiphertextLength(algorithmId);
		// the two ciphertexts and the size octet
		CheckRange(ecdhLen + mlkemLen + 1, enc);
		int size = enc[ecdhLen + mlkemLen] & 0xff;
		CheckRange(ecdhLen + mlkemLen + 1 + size, enc);
		if (containsSKAlg && size < 1) {
			// the v3 size octet covers the symmetric algorithm octet plus the wrapped key, so a declared
			// size of zero leaves no room for it
			throw new PgpException("encoded length out of range");
		}
		byte[] ecdhCipherText = Arrays.CopyOfRange(enc, 0, ecdhLen);
		byte[] mlkemCipherText = Arrays.CopyOfRange(enc, ecdhLen, ecdhLen + mlkemLen);
		int wrappedOff = ecdhLen + mlkemLen + 1 + (containsSKAlg ? 1 : 0);
		int wrappedLen = size - (containsSKAlg ? 1 : 0);
		byte[] wrapped = Arrays.CopyOfRange(enc, wrappedOff, wrappedOff + wrappedLen);
		byte[] symAlg = containsSKAlg ? new byte[] { enc[ecdhLen + mlkemLen + 1] } : new byte[0];
		return new byte[][] { ecdhCipherText, mlkemCipherText, wrapped, symAlg };
	}

	/// <summary>
	/// Return the offset of the symmetric algorithm octet in the algorithm-specific field of a v3 PKESK packet
	/// of a composite scheme: just past the two ciphertexts and the size octet.
	/// </summary>
	/// <param name="algorithmId">the public key algorithm ID of the packet</param>
	/// <returns>offset of the symmetric algorithm octet</returns>
	public static int GetV3SymmetricAlgorithmOffset(int algorithmId) {
		return MLKemCompositePublicBcpgKey.GetECDHPublicKeyLength(algorithmId) + MLKemCompositePublicBcpgKey.GetMLKEMCiphertextLength(algorithmId) + 1;
	}

	private static void CheckRange(int len, byte[] enc) {
		if (len > enc.Length) {
			throw new PgpException("encoded length out of range");
		}
	}
}
