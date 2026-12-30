namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using Integers = Org.BouncyCastle.Utilities.Integers;

public partial class IsoTrailers {
	private static readonly Map<string, int?> trailerMap;

	public const int TRAILER_IMPLICIT = 0xBC;

	public const int TRAILER_RIPEMD160 = 0x31CC;

	public const int TRAILER_RIPEMD128 = 0x32CC;

	public const int TRAILER_SHA1 = 0x33CC;

	public const int TRAILER_SHA256 = 0x34CC;

	public const int TRAILER_SHA512 = 0x35CC;

	public const int TRAILER_SHA384 = 0x36CC;

	public const int TRAILER_WHIRLPOOL = 0x37CC;

	public const int TRAILER_SHA224 = 0x38CC;

	public const int TRAILER_SHA512_224 = 0x39CC;

	public const int TRAILER_SHA512_256 = 0x3aCC;

	public static int? GetTrailer(IDigest digest) {
		return (int?)trailerMap.Get(digest.AlgorithmName);
		// JDK 1.4 compatibility
	}

	public static bool NoTrailerAvailable(IDigest digest) {
		return !trailerMap.ContainsKey(digest.AlgorithmName);
	}

	static IsoTrailers() {
		{
			Map<string, int?> trailers = new HashMap<string, int?>();
			trailers.Put("RIPEMD128", Integers.ValueOf(TRAILER_RIPEMD128));
			trailers.Put("RIPEMD160", Integers.ValueOf(TRAILER_RIPEMD160));
			trailers.Put("SHA-1", Integers.ValueOf(TRAILER_SHA1));
			trailers.Put("SHA-224", Integers.ValueOf(TRAILER_SHA224));
			trailers.Put("SHA-256", Integers.ValueOf(TRAILER_SHA256));
			trailers.Put("SHA-384", Integers.ValueOf(TRAILER_SHA384));
			trailers.Put("SHA-512", Integers.ValueOf(TRAILER_SHA512));
			trailers.Put("SHA-512/224", Integers.ValueOf(TRAILER_SHA512_224));
			trailers.Put("SHA-512/256", Integers.ValueOf(TRAILER_SHA512_256));
			trailers.Put("Whirlpool", Integers.ValueOf(TRAILER_WHIRLPOOL));
			trailerMap = Collections.UnmodifiableMap(trailers);
		}
	}
}
