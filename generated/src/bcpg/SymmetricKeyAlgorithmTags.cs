namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>Basic tags for symmetric key algorithms.</summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-symmetric-key-algorithms"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc4880.html#section-9.2"/>
/// <seealso href="https://www.ietf.org/archive/id/draft-koch-librepgp-00.html#name-symmetric-key-algorithms"/>
public partial interface ISymmetricKeyAlgorithmTags {
	/// <summary>Plaintext or unencrypted data.</summary>
	public const int Null = 0;

	/// <summary>IDEA.</summary>
	public const int Idea = 1;

	/// <summary>Triple-DES (DES-EDE, as per spec - 168-bit key derived from 192).</summary>
	public const int TripleDes = 2;

	/// <summary>CAST5 (128-bit key, as per RFC 2144).</summary>
	public const int Cast5 = 3;

	/// <summary>Blowfish (128-bit key, 16 rounds).</summary>
	public const int Blowfish = 4;

	/// <summary>Reserved for SAFER-SK128 (13 rounds).</summary>
	public const int Safer = 5;

	/// <summary>Reserved for DES/SK.</summary>
	public const int Des = 6;

	/// <summary>AES with 128-bit key.</summary>
	public const int Aes128 = 7;

	/// <summary>AES with 192-bit key.</summary>
	public const int Aes192 = 8;

	/// <summary>AES with 256-bit key.</summary>
	public const int Aes256 = 9;

	/// <summary>Twofish with 256-bit key.</summary>
	public const int Twofish = 10;

	/// <summary>Camellia with 128-bit key.</summary>
	public const int Camellia128 = 11;

	/// <summary>Camellia with 192-bit key.</summary>
	public const int Camellia192 = 12;

	/// <summary>Camellia with 256-bit key.</summary>
	public const int Camellia256 = 13;
}
