namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using Integers = Org.BouncyCastle.Utilities.Integers;

public partial class IsoTrailers {
	private static readonly Map<string, int?> trailerMap;

	public const int TrailerImplicit = 0xBC;

	public const int TrailerRipemd160 = 0x31CC;

	public const int TrailerRipemd128 = 0x32CC;

	public const int TrailerSha1 = 0x33CC;

	public const int TrailerSha256 = 0x34CC;

	public const int TrailerSha512 = 0x35CC;

	public const int TrailerSha384 = 0x36CC;

	public const int TrailerWhirlpool = 0x37CC;

	public const int TrailerSha224 = 0x38CC;

	public const int TrailerSha512_224 = 0x39CC;

	public const int TrailerSha512_256 = 0x3aCC;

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
			trailers.Put("RIPEMD128", Integers.ValueOf(TrailerRipemd128));
			trailers.Put("RIPEMD160", Integers.ValueOf(TrailerRipemd160));
			trailers.Put("SHA-1", Integers.ValueOf(TrailerSha1));
			trailers.Put("SHA-224", Integers.ValueOf(TrailerSha224));
			trailers.Put("SHA-256", Integers.ValueOf(TrailerSha256));
			trailers.Put("SHA-384", Integers.ValueOf(TrailerSha384));
			trailers.Put("SHA-512", Integers.ValueOf(TrailerSha512));
			trailers.Put("SHA-512/224", Integers.ValueOf(TrailerSha512_224));
			trailers.Put("SHA-512/256", Integers.ValueOf(TrailerSha512_256));
			trailers.Put("Whirlpool", Integers.ValueOf(TrailerWhirlpool));
			trailerMap = Collections.UnmodifiableMap(trailers);
		}
	}
}
