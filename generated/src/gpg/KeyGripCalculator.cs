namespace Org.BouncyCastle.Gpg;

using Org.BouncyCastle.Sharpen;
using IBcpgKey = Org.BouncyCastle.Bcpg.IBcpgKey;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using IPgpDigestCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculator;
using RsaPublicBcpgKey = Org.BouncyCastle.Bcpg.RsaPublicBcpgKey;

/*
 * Compute the GnuPG-style "keygrip" for a public key. The keygrip is a 20-byte
 * SHA-1 identifier used by GnuPG 2.x to look up a key without exposing the
 * fingerprint, and is documented in {@code agent/keyformat.txt} of the GnuPG
 * source tree.
 * <p>
 * The supplied {@link PGPDigestCalculator} must wrap SHA-1; the keygrip
 * algorithm is fixed by the GnuPG specification.
 * </p>
 * <p>
 * Currently RSA public keys are supported; the algorithm matches libgcrypt's
 * RSA {@code compute_keygrip}, which hashes n as it appears in the key's
 * S-expression: the signed (two's complement) big-endian encoding, so a modulus
 * with its top bit set, as every full-length RSA modulus has, is hashed with a
 * leading zero byte.
 * </p>
 */
public partial class KeyGripCalculator {
	private readonly IPgpDigestCalculator digestCalculator;

	/*
	 * @param digestCalculator a SHA-1 digest calculator used to compute the keygrip.
	 */
	public KeyGripCalculator(IPgpDigestCalculator digestCalculator) {
		if (digestCalculator.GetAlgorithm() != IHashAlgorithmTags.SHA1) {
			throw new System.ArgumentException("keygrip calculator requires SHA-1");
		}
		this.digestCalculator = digestCalculator;
	}

	/*
	 * Compute the keygrip for the supplied PGP public-key material.
	 *
	 * @param key the BCPGKey to be hashed.
	 * @return 20 bytes of SHA-1 output.
	 * @throws IOException if writing to the digest calculator fails.
	 * @throws IllegalArgumentException if no keygrip algorithm is registered for the key type.
	 */
	public virtual byte[] CalculateKeygrip(IBcpgKey key) {
		if (!(key is RsaPublicBcpgKey)) {
			throw new System.ArgumentException("keygrip calculation not yet supported for " + key.GetType().GetName());
		}
		digestCalculator.Reset();
		OutputStream @out = digestCalculator.GetOutputStream();
		byte[] n = ((RsaPublicBcpgKey)key).Modulus.ToByteArray();
		@out.Write(n);
		@out.Close();
		return digestCalculator.GetDigest();
	}
}
