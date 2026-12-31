namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>Basic tags for compression algorithms.</summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc4880.html#section-9.3"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-compression-algorithms"/>
/// <seealso href="https://www.ietf.org/archive/id/draft-koch-librepgp-00.html#name-compression-algorithms"/>
public partial interface ICompressionAlgorithmTags {
	/// <summary>No compression.</summary>
	public const int Uncompressed = 0;

	/// <summary>ZIP (RFC 1951) compression. Unwrapped DEFLATE.</summary>
	public const int Zip = 1;

	/// <summary>ZLIB (RFC 1950) compression. DEFLATE with a wrapper for better error detection.</summary>
	public const int Zlib = 2;

	/// <summary>BZIP2 compression. Better compression than ZIP but much slower to compress and decompress.</summary>
	public const int Bzip2 = 3;
}
