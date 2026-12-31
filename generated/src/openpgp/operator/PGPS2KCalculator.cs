namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using S2k = Org.BouncyCastle.Bcpg.S2k;

/// <summary>
/// Derives a key from a passphrase for a memory-hard <see cref="S2k"/> specifier (currently
/// <see cref="S2k.Argon2">Argon2</see>, RFC 9580 sec. 3.7.1.4).
/// </summary>
/// <remarks>
/// This is the operator-level abstraction for the one part of the OpenPGP string-to-key process that is
/// not expressible through a <see cref="IPgpDigestCalculator"/>: a memory-hard KDF. Concrete implementations live
/// in the <c>.bc</c> and <c>.jcajce</c> operator subpackages so that the top-level operator package does
/// not depend on a particular crypto provider.
/// </remarks>
public partial interface IPgps2kCalculator {
	/// <summary>Return the algorithm type</summary>
	int GetType();

	/// <summary>
	/// Derive <c>keyLen</c> bytes from the supplied passphrase using the parameters carried by the given
	/// <see cref="S2k.Argon2">Argon2</see> S2K specifier.
	/// </summary>
	/// <param name="passPhrase">the passphrase.</param>
	/// <param name="s2k">an <see cref="S2k.Argon2"/> S2K carrying the salt, passes, parallelism and memory size.</param>
	/// <param name="keyLen">the number of key bytes to produce.</param>
	/// <returns>the derived key.</returns>
	/// <exception cref="PgpException">on error.</exception>
	byte[] MakeKey(char[] passPhrase, S2k s2k, int keyLen);
}
