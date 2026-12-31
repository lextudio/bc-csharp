namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>RFC 2246</summary>
/// <remarks>
/// Note that the values here are implementation-specific and arbitrary. It is recommended not to
/// depend on the particular values (e.g. serialization).
/// </remarks>
public partial class KeyExchangeAlgorithm {
	/*
	 * NOTE: We interpret TLS 1.3 cipher suites as having a NULL key exchange
	 */
	public const int Null = 0;

	public const int Rsa = 1;

	public const int RsaExport = 2;

	public const int DheDss = 3;

	public const int DheDssExport = 4;

	public const int DheRsa = 5;

	public const int DheRsaExport = 6;

	public const int DhDss = 7;

	public const int DhDssExport = 8;

	public const int DhRsa = 9;

	public const int DhRsaExport = 10;

	public const int DH_anon = 11;

	public const int DH_anon_EXPORT = 12;

	/*
	 * RFC 4279
	 */
	public const int Psk = 13;

	public const int DhePsk = 14;

	public const int RsaPsk = 15;

	/*
	 * RFC 4429
	 */
	public const int EcdhEcdsa = 16;

	public const int EcdheEcdsa = 17;

	public const int EcdhRsa = 18;

	public const int EcdheRsa = 19;

	public const int ECDH_anon = 20;

	/*
	 * RFC 5054
	 */
	public const int Srp = 21;

	public const int SrpDss = 22;

	public const int SrpRsa = 23;

	/*
	 * RFC 5489
	 */
	public const int EcdhePsk = 24;

	/*
	 * GMT 0024-2014
	 */
	public const int Sm2 = 25;

	/*
	 * RFC 9189
	 */
	public const int Gostr341112_256 = 26;

	public static bool IsAnonymous(int keyExchangeAlgorithm) {
		switch (keyExchangeAlgorithm) {
		case DH_anon:
		case DH_anon_EXPORT:
		case ECDH_anon:
			return true;
		default:
			return false;
		}
	}
}
