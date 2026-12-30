namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using IAsymmetricBlockCipher = Org.BouncyCastle.Crypto.IAsymmetricBlockCipher;
using RsaBlindedEngine = Org.BouncyCastle.Crypto.Engines.RsaBlindedEngine;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using RsaPrivateCrtKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaPrivateCrtKeyParameters;

/*
 * Server side of the RSA Blind Signature Scheme with Appendix (RSABSSA) defined
 * in RFC 9474. Implements the {@code BlindSign} step (sec. 4.3): given a blinded
 * message produced by {@link RSABlindSignatureClient#blind}, compute
 * {@code s = m^d mod n} and return it, after a self-consistency check
 * ({@code s^e == m mod n}) that catches CRT faults before the value leaves
 * the server.
 * <p>
 * The private-key operation is driven through
 * {@link org.bouncycastle.crypto.engines.RSABlindedEngine} so the modular
 * exponentiation is itself blinded against timing side-channels — orthogonal to
 * the RFC 9474 client/server blinding, which only hides the message.
 * <p>
 * The variant choice (PSS vs PSSZERO, randomised vs deterministic) is opaque
 * to the server — only the client cares — so this class is variant-agnostic.
 */
public partial class RsaBlindSignatureServer {
	private readonly RsaKeyParameters privateKey;

	private readonly BigInteger publicExponent;

	private readonly int modulusLen;

	private readonly IAsymmetricBlockCipher engine;

	/*
	 * @param privateKey the server's RSA private key. CRT-form
	 *                   ({@link RSAPrivateCrtKeyParameters}) is strongly
	 *                   recommended; the public exponent must be available
	 *                   for the RSAVP1 self-check (RFC 9474 sec. 4.3 step 3).
	 */
	public RsaBlindSignatureServer(RsaKeyParameters privateKey) {
		if (privateKey == null) {
			throw new System.ArgumentNullException(null, "'privateKey' cannot be null");
		}
		if (!privateKey.IsPrivate) {
			throw new System.ArgumentException("RSA parameters should be for a private key");
		}
		BigInteger e = null;
		if (privateKey is RsaPrivateCrtKeyParameters) {
			e = ((RsaPrivateCrtKeyParameters)privateKey).PublicExponent;
		}
		if (e == null) {
			throw new System.ArgumentException("public exponent required for RFC 9474 BlindSign self-check");
		}
		this.privateKey = privateKey;
		this.publicExponent = e;
		this.modulusLen = BigIntegers.GetUnsignedByteLength(privateKey.Modulus);
		this.engine = new RsaBlindedEngine();
		this.engine.Init(true, privateKey);
	}

	/*
	 * RFC 9474 sec. 4.3 {@code BlindSign}. Verifies {@code blindedMsg} as an
	 * integer in {@code [0, n)} of the modulus length, applies RSASP1, and
	 * checks that RSAVP1 round-trips back to the input before returning.
	 *
	 * @param blindedMsg the blinded message received from the client; must be
	 *                   exactly {@code modulus_len} bytes.
	 * @return the blinded signature, {@code modulus_len} bytes.
	 * @throws CryptoException if the input is the wrong length, out of range,
	 *                         or the RSASP1/RSAVP1 round-trip fails (CRT fault).
	 */
	public virtual byte[] BlindSign(byte[] blindedMsg) {
		if (blindedMsg.Length != modulusLen) {
			throw new CryptoException("blinded message has wrong length: expected " + modulusLen + ", got " + blindedMsg.Length);
		}
		BigInteger n = privateKey.Modulus;
		BigInteger m = BigIntegers.FromUnsignedByteArray(blindedMsg);
		if (m.CompareTo(n) >= 0) {
			throw new CryptoException("blinded message out of range");
		}
		byte[] sBytes;
		try {
			sBytes = engine.ProcessBlock(blindedMsg, 0, blindedMsg.Length);
		}
		catch (System.Exception ex) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(ex)) {
			throw new CryptoException("signing failure", ex);
		}
		BigInteger s = BigIntegers.FromUnsignedByteArray(sBytes);
		if (!s.ModPow(publicExponent, n).Equals(m)) {
			throw new CryptoException("signing failure");
		}
		return BigIntegers.AsUnsignedByteArray(modulusLen, s);
	}
}
