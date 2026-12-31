namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>Basic tags for hash algorithms.</summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc4880.html#section-9.4"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-hash-algorithms"/>
/// <seealso href="https://www.ietf.org/archive/id/draft-koch-librepgp-01.html#name-hash-algorithms"/>
public partial interface IHashAlgorithmTags {
	/// <summary>
	/// MD5.
	/// Implementations MUST NOT use this to generate signatures.
	/// Implementations MUST NOT use this as a hash function in ECDH KDFs.
	/// Implementations MUST NOT generate packets with this hash function in an S2K KDF.
	/// Implementations MUST NOT use this hash function in an S2K KDF to decrypt v6+ packets.
	/// </summary>
	public const int Md5 = 1;

	/// <summary>
	/// SHA-1.
	/// Implementations MUST NOT use this to generate signatures.
	/// Implementations MUST NOT use this as a hash function in ECDH KDFs.
	/// Implementations MUST NOT generate packets with this hash function in an S2K KDF.
	/// Implementations MUST NOT use this hash function in an S2K KDF to decrypt v6+ packets.
	/// </summary>
	public const int Sha1 = 2;

	/// <summary>
	/// RIPEMD-160.
	/// Implementations MUST NOT use this to generate signatures.
	/// Implementations MUST NOT use this as a hash function in ECDH KDFs.
	/// Implementations MUST NOT generate packets with this hash function in an S2K KDF.
	/// Implementations MUST NOT use this hash function in an S2K KDF to decrypt v6+ packets.
	/// </summary>
	public const int Ripemd160 = 3;

	/// <summary>Reserved for double-width SHA (experimental).</summary>
	public const int DoubleSha = 4;

	/// <summary>Reserved for MD2.</summary>
	public const int Md2 = 5;

	/// <summary>Reserved for TIGER/192.</summary>
	public const int Tiger192 = 6;

	/// <summary>Reserved for HAVAL (5 pass, 160-bit).</summary>
	public const int Haval5_160 = 7;

	/// <summary>
	/// SHA2-256.
	/// Compliant implementations MUST implement.
	/// </summary>
	public const int Sha256 = 8;

	/// <summary>SHA2-384.</summary>
	public const int Sha384 = 9;

	/// <summary>SHA2-512.</summary>
	public const int Sha512 = 10;

	/// <summary>SHA2-224.</summary>
	public const int Sha224 = 11;

	/// <summary>SHA3-256.</summary>
	public const int Sha3_256 = 12;

	/// <summary>SHA3-512.</summary>
	public const int Sha3_512 = 14;

	/// <summary>Reserved for MD4.</summary>
	/// <remarks>Deprecated. non-standard</remarks>
	public const int Md4 = 301;

	/// <summary>Reserved for SHA3-224.</summary>
	/// <remarks>Deprecated. non-standard</remarks>
	public const int Sha3_224 = 312;

	/// <summary>Reserved for SHA3-256.</summary>
	/// <remarks>Deprecated. non-standard</remarks>
	public const int Sha3_256Old = 313;

	/// <summary>Reserved for SHA3-384.</summary>
	/// <remarks>Deprecated. non-standard</remarks>
	public const int Sha3_384 = 314;

	/// <summary>Reserved for SHA3-512.</summary>
	/// <remarks>Deprecated. non-standard</remarks>
	public const int Sha3_512Old = 315;

	/// <summary>Reserved for SM3.</summary>
	/// <remarks>Deprecated. non-standard</remarks>
	public const int Sm3 = 326;
}
