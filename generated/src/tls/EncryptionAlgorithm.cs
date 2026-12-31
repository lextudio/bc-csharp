namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>RFC 2246</summary>
/// <remarks>
/// Note that the values here are implementation-specific and arbitrary. It is recommended not to
/// depend on the particular values (e.g. serialization).
/// </remarks>
public partial class EncryptionAlgorithm {
	public const int Null = 0;

	public const int Rc4_40 = 1;

	public const int Rc4_128 = 2;

	public const int Rc2Cbc40 = 3;

	public const int IdeaCbc = 4;

	public const int Des40Cbc = 5;

	public const int DesCbc = 6;

	public const int _3DES_EDE_CBC = 7;

	/*
	 * RFC 3268
	 */
	public const int Aes128Cbc = 8;

	public const int Aes256Cbc = 9;

	/*
	 * RFC 5289
	 */
	public const int Aes128Gcm = 10;

	public const int Aes256Gcm = 11;

	/*
	 * RFC 5932
	 */
	public const int Camellia128Cbc = 12;

	public const int Camellia256Cbc = 13;

	/*
	 * RFC 4162
	 */
	public const int SeedCbc = 14;

	/*
	 * RFC 6655
	 */
	public const int Aes128Ccm = 15;

	public const int Aes128Ccm8 = 16;

	public const int Aes256Ccm = 17;

	public const int Aes256Ccm8 = 18;

	/*
	 * RFC 6367
	 */
	public const int Camellia128Gcm = 19;

	public const int Camellia256Gcm = 20;

	/*
	 * RFC 7905
	 */
	public const int Chacha20Poly1305 = 21;

	/*
	 * RFC 6209
	 */
	public const int Aria128Cbc = 22;

	public const int Aria256Cbc = 23;

	public const int Aria128Gcm = 24;

	public const int Aria256Gcm = 25;

	/*
	 * RFC 8998
	 */
	public const int Sm4Ccm = 26;

	public const int Sm4Gcm = 27;

	/*
	 * GMT 0024-2014
	 */
	public const int Sm4Cbc = 28;

	/*
	 * RFC 9189
	 */
	public const int KuznyechikCtrOmac = 29;

	public const int MagmaCtrOmac = 30;

	public const int _28147_CNT_IMIT = 31;

	/*
	 * RFC 9150
	 */
	public const int NullHmacSha256 = 32;

	public const int NullHmacSha384 = 33;
}
