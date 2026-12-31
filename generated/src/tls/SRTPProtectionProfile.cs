namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial class SrtpProtectionProfile {
	/*
	 * RFC 5764 4.1.2.
	 */
	public const int SrtpAes128CmHmacSha1_80 = 0x0001;

	public const int SrtpAes128CmHmacSha1_32 = 0x0002;

	/// <summary>Removed by draft-ietf-avt-dtls-srtp-04. IANA: Unassigned.</summary>
	public const int DraftSrtpAes256CmSha1_80 = 0x0003;

	/// <summary>Removed by draft-ietf-avt-dtls-srtp-04. IANA: Unassigned.</summary>
	public const int DraftSrtpAes256CmSha1_32 = 0x0004;

	public const int SrtpNullHmacSha1_80 = 0x0005;

	public const int SrtpNullHmacSha1_32 = 0x0006;

	/*
	 * RFC 7714 14.2.
	 */
	public const int SrtpAeadAes128Gcm = 0x0007;

	public const int SrtpAeadAes256Gcm = 0x0008;

	/*
	 * RFC 8723 10.1.
	 */
	public const int DoubleAeadAes128GcmAeadAes128Gcm = 0x0009;

	public const int DoubleAeadAes256GcmAeadAes256Gcm = 0x000A;

	/*
	 * RFC 8269 6.1.
	 */
	public const int SrtpAria128CtrHmacSha1_80 = 0x000B;

	public const int SrtpAria128CtrHmacSha1_32 = 0x000C;

	public const int SrtpAria256CtrHmacSha1_80 = 0x000D;

	public const int SrtpAria256CtrHmacSha1_32 = 0x000E;

	public const int SrtpAeadAria128Gcm = 0x000F;

	public const int SrtpAeadAria256Gcm = 0x0010;
}
