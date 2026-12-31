namespace Org.BouncyCastle.Gpg;

using Org.BouncyCastle.Sharpen;
using IBcpgKey = Org.BouncyCastle.Bcpg.IBcpgKey;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using IPgpDigestCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculator;
using RsaPublicBcpgKey = Org.BouncyCastle.Bcpg.RsaPublicBcpgKey;

/// <summary>
/// Compute the GnuPG-style "keygrip" for a public key. The keygrip is a 20-byte
/// SHA-1 identifier used by GnuPG 2.x to look up a key without exposing the
/// fingerprint, and is documented in <c>agent/keyformat.txt</c> of the GnuPG
/// source tree.
/// </summary>
/// <remarks>
/// <para>
/// The supplied <see cref="IPgpDigestCalculator"/> must wrap SHA-1; the keygrip
/// algorithm is fixed by the GnuPG specification.
/// </para>
/// <para>
/// Currently RSA public keys are supported; the algorithm matches libgcrypt's
/// RSA <c>compute_keygrip</c>, which hashes n as it appears in the key's
/// S-expression: the signed (two's complement) big-endian encoding, so a modulus
/// with its top bit set, as every full-length RSA modulus has, is hashed with a
/// leading zero byte.
/// </para>
/// </remarks>
public partial class KeyGripCalculator {
	private readonly IPgpDigestCalculator digestCalculator;

	/// <param name="digestCalculator">a SHA-1 digest calculator used to compute the keygrip.</param>
	public KeyGripCalculator(IPgpDigestCalculator digestCalculator) {
		if (digestCalculator.Algorithm != IHashAlgorithmTags.Sha1) {
			throw new System.ArgumentException("keygrip calculator requires SHA-1");
		}
		this.digestCalculator = digestCalculator;
	}

	/// <summary>Compute the keygrip for the supplied PGP public-key material.</summary>
	/// <param name="key">the BCPGKey to be hashed.</param>
	/// <returns>20 bytes of SHA-1 output.</returns>
	/// <remarks>
	/// <para>Throws <c>IOException</c> if writing to the digest calculator fails.</para><para>Throws <c>IllegalArgumentException</c> if no keygrip algorithm is registered for the key type.</para>
	/// </remarks>
	public virtual byte[] CalculateKeygrip(IBcpgKey key) {
		if (!(key is RsaPublicBcpgKey)) {
			throw new System.ArgumentException("keygrip calculation not yet supported for " + key.GetType().GetName());
		}
		digestCalculator.Reset();
		OutputStream @out = digestCalculator.OutputStream;
		byte[] n = ((RsaPublicBcpgKey)key).Modulus.ToByteArray();
		@out.Write(n);
		@out.Close();
		return digestCalculator.Digest;
	}
}
