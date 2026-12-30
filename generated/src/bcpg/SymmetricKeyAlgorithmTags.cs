namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/*
 * Basic tags for symmetric key algorithms.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-symmetric-key-algorithms">
 *     RFC9580 - Symmetric-Key Algorithms</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc4880.html#section-9.2">
 *     RFC4880 - Symmetric-Key Algorithms</a>
 * @see <a href="https://www.ietf.org/archive/id/draft-koch-librepgp-00.html#name-symmetric-key-algorithms">
 *     LibrePGP - Symmetric-Key Algorithms</a>
 */
public partial interface ISymmetricKeyAlgorithmTags {
	/*
	 * Plaintext or unencrypted data.
	 */
	public const int NULL = 0;

	/*
	 * IDEA.
	 */
	public const int IDEA = 1;

	/*
	 * Triple-DES (DES-EDE, as per spec - 168-bit key derived from 192).
	 */
	public const int TRIPLE_DES = 2;

	/*
	 * CAST5 (128-bit key, as per RFC 2144).
	 */
	public const int CAST5 = 3;

	/*
	 * Blowfish (128-bit key, 16 rounds).
	 */
	public const int BLOWFISH = 4;

	/*
	 * Reserved for SAFER-SK128 (13 rounds).
	 */
	public const int SAFER = 5;

	/*
	 * Reserved for DES/SK.
	 */
	public const int DES = 6;

	/*
	 * AES with 128-bit key.
	 */
	public const int AES_128 = 7;

	/*
	 * AES with 192-bit key.
	 */
	public const int AES_192 = 8;

	/*
	 * AES with 256-bit key.
	 */
	public const int AES_256 = 9;

	/*
	 * Twofish with 256-bit key.
	 */
	public const int TWOFISH = 10;

	/*
	 * Camellia with 128-bit key.
	 */
	public const int CAMELLIA_128 = 11;

	/*
	 * Camellia with 192-bit key.
	 */
	public const int CAMELLIA_192 = 12;

	/*
	 * Camellia with 256-bit key.
	 */
	public const int CAMELLIA_256 = 13;
}
